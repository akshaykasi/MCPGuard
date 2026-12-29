# API and protocol reference

Base URL for local development: `http://127.0.0.1:8000`.

- Interactive OpenAPI: `/docs` (Swagger UI), `/redoc`, `/openapi.json`.
- **Canonical dashboard API prefix: `/api/v1`** (all endpoint tables below use this prefix).
- Legacy compatibility alias: `/api` mounts the same router but is hidden from OpenAPI (`include_in_schema=False`); prefer `/api/v1` for all new clients and scripts.
- MCP gateway: `/mcp/gateway` (Streamable HTTP).
- WebSocket: `/ws/security-events`.
- Next.js-only browser routes (not part of the FastAPI schema): `/api/auth/login` and `/api/auth/logout` on the frontend origin, plus `/api/proxy/*` for authenticated browser-to-backend proxying.

The OpenAPI schema declares two security schemes: `bearerAuth` (dashboard JWT or MCP
API key) and `sessionCookie` (`mcpguard_access_token`). Individual dashboard routes
still enforce their documented RBAC permission.

## Authentication

### Dashboard login

```http
POST /api/v1/auth/login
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
| POST | `/api/v1/auth/logout` | Clear the cookie. |
| GET | `/api/v1/auth/me` | Current user and effective permissions. |
| POST | `/api/v1/auth/ws-ticket` | Single-use, short-lived WebSocket ticket. |

### MCP client authentication

Create a client under **Settings → MCP clients** or `POST /api/v1/clients`. The response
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
| `security_analyst` | Dashboard/events/threats read, threat triage, policy read/evaluate, approvals read/decide, audit read, research read, lab run, servers/tools/clients read, graph/behavior/evaluations/incidents read, behavior write, evaluations write, incident write and replay, reports/models/sandbox read. |
| `developer` | Dashboard/events/threats read, policy read/evaluate, research read, lab run, servers/tools/approvals/clients read, graph/behavior/evaluations/incidents read, evaluations write, reports/models/sandbox read. |
| `viewer` | Dashboard/events/threats/policies/research/servers/tools/approvals/graph/behavior/evaluations/incidents/reports/models/sandbox read only. |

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
| GET | `/api/v1/health` | public | Liveness, database check, gateway counts, stored event count, live subscriber count and component health. |

`components` is additive, best-effort status; an unavailable optional component is
reported inside `components` and does not turn liveness into an error:

- `semantic_classifier`: `available`, `model_version`, `threshold`, `error`.
- `behavior_models`: `profiles`, `active_profiles`, `model_versions` counts.
- `graph`: `backend` and `neo4j_configured` (live Neo4j connectivity is not probed).
- `sandbox`: `enabled`, `execution_available`, `fail_closed`, `reason`.
- `evaluation`: `dataset_available`, `version`, `scenario_count`, `dataset_sha256`, `error`.

### Dashboard

| Method | Path | Permission | Notes |
| --- | --- | --- | --- |
| GET | `/api/v1/dashboard/overview` | `dashboard:read` | Live aggregates: decisions, risk trend, recent events, posture. Supports a server-side `hours` window. |

### Request events

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/events` | `events:read` |
| GET | `/api/v1/events/categories` | `events:read` |
| GET | `/api/v1/events/export` | `events:read` |
| GET | `/api/v1/events/{event_id}` | `events:read` |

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
| GET | `/api/v1/threats` | `threats:read` |
| GET | `/api/v1/threats/summary` | `threats:read` |
| GET | `/api/v1/threats/{threat_id}` | `threats:read` |
| PATCH | `/api/v1/threats/{threat_id}` | `threats:write` |

Triage body:

```json
{"status": "investigating|resolved|false_positive|open", "resolution_note": "..."}
```

Threats aggregate repeated findings by rule/server/tool/client while open or
investigating. They survive retention deletion of their sample request event.

### Threat graph

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/graph` | `graph:read` |
| GET | `/api/v1/graph/neo4j/status` | `graph:read` |
| GET | `/api/v1/graph/nodes/{node_id}` | `graph:read` |
| POST | `/api/v1/graph/analyze` | `graph:read` |
| POST | `/api/v1/graph/sync` | `policies:write` |

`GET /api/v1/graph` projects recorded request events into a NetworkX-backed node/edge
document (clients, servers, tools, resource classes and sequence edges) with causal
findings `GRP-001`..`GRP-004`. Filters: `limit` (10–1500) and `data_origin`
(`live|security_lab|evaluation|benchmark`). Findings include node and edge paths.
`POST /api/v1/graph/analyze` is a dry run that appends a synthetic call to the sequence
without persisting an event. `POST /api/v1/graph/sync` pushes the projection to Neo4j
only when configured and returns `503` otherwise (audited `graph.sync`).

### Behavioral analytics

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/behavior/overview` | `behavior:read` |
| GET | `/api/v1/behavior/subjects` | `behavior:read` |
| GET | `/api/v1/behavior/profiles` | `behavior:read` |
| GET | `/api/v1/behavior/profiles/{subject_id}` | `behavior:read` |
| GET | `/api/v1/behavior/assessments` | `behavior:read` |
| POST | `/api/v1/behavior/train` | `behavior:write` |
| POST | `/api/v1/behavior/score` | `behavior:read` |

Profiles are per-client Isolation Forest baselines (`iforest-v1.1.0-...`, scoring
schema `hybrid_iforest_deviation_v1`) trained only from live, allowed, completed
request events in the last 30 days (minimum 20 events). `POST /train` trains or
refreshes selected subjects and is audited; `POST /score` is a dry run that persists
nothing. The `BEH-001` finding never blocks alone (monitor below 0.85, high /
require_approval at ≥ 0.85). A missing or tampered model artifact degrades to the
`cold_start` state rather than failing open.

### MCP servers

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/servers/available-entrypoints` | `servers:write` |
| GET | `/api/v1/servers` | `servers:read` |
| POST | `/api/v1/servers` | `servers:write` |
| GET | `/api/v1/servers/{server_id}` | `servers:read` |
| PATCH | `/api/v1/servers/{server_id}` | `servers:write` |
| POST | `/api/v1/servers/{server_id}/test` | `servers:write` |
| POST | `/api/v1/servers/{server_id}/baseline/approve` | `servers:write` |
| DELETE | `/api/v1/servers/{server_id}` | `servers:write` |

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
| GET | `/api/v1/tools` | `tools:read` |
| GET | `/api/v1/tools/{tool_id}` | `tools:read` |
| GET | `/api/v1/tools/{tool_id}/baseline-history` | `tools:read` |
| PATCH | `/api/v1/tools/{tool_id}` | `tools:write` |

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
| GET | `/api/v1/policies` | `policies:read` |
| GET | `/api/v1/policies/{policy_id}` | `policies:read` |
| POST | `/api/v1/policies` | `policies:write` |
| PUT | `/api/v1/policies/{policy_id}` | `policies:write` |
| DELETE | `/api/v1/policies/{policy_id}` | `policies:write` |
| POST | `/api/v1/policies/evaluate` | `policies:evaluate` |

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
| GET | `/api/v1/approvals` | `approvals:read` |
| GET | `/api/v1/approvals/summary` | `approvals:read` |
| GET | `/api/v1/approvals/{approval_id}` | `approvals:read` |
| POST | `/api/v1/approvals/{approval_id}/decision` | `approvals:decide` |

Decision body: `{"decision": "approve|reject", "note": "..."}`.

An approval is bound to the client, server, tool and the SHA-256 of canonical
arguments. It expires (`gateway.approval_ttl_minutes`, default 15). Approving extends
the execution window from the decision time. Consumption is atomic and single-use;
replaying the same approved call returns a block and an `approval_invalid` event.
A response cannot be interactively approved — high-risk responses are withheld.

### Incidents

| Method | Path | Permission | Notes |
| --- | --- | --- | --- |
| GET | `/api/v1/incidents` | `incidents:read` | Filters: `status`, `severity`, `category`, `assigned_to`, `q`; paginated (`page`, `page_size`). |
| GET | `/api/v1/incidents/summary` | `incidents:read` | Counts by status/severity, active counts and replay totals. |
| POST | `/api/v1/incidents` | `incidents:write` | Create an incident (201, audited `incident.create`). |
| GET | `/api/v1/incidents/{incident_id}` | `incidents:read` | Detail with embedded `evidence` and synthesized `timeline`. |
| PATCH | `/api/v1/incidents/{incident_id}` | `incidents:write` | Update title/description/severity/status/assignee/resolution (audited `incident.update` when fields change). |
| POST | `/api/v1/incidents/{incident_id}/evidence` | `incidents:write` | Add note, evidence, timeline, control or linked request event (201, audited `incident.evidence.add`). |
| GET | `/api/v1/incidents/{incident_id}/evidence` | `incidents:read` | List evidence; optional `evidence_type` filter. |
| GET | `/api/v1/incidents/{incident_id}/timeline` | `incidents:read` | Chronological timeline synthesized from creation + evidence records. |
| POST | `/api/v1/incidents/{incident_id}/replay` | `incidents:replay` | Sanitized in-memory replay of linked request events (audited `incident.replay`). |

Create body: `title` (3–250 chars), `description`, `severity`
(`low|medium|high|critical`), `category`, optional `assigned_to` (must be an active
dashboard user) and `related_event_ids` (≤ 50 existing request event UUIDs; duplicates
are linked once). New incidents start `status: "open"`, `source: "manual"`,
`data_origin: "live"`; `risk_score` is the maximum recorded risk score of linked events.
Title, description, category, evidence titles/summaries and structured evidence data are
sanitized before persistence (secrets, emails and PII redacted).

Linking a request event captures a control snapshot in the evidence record:
`event_snapshot` (sanitized event detail plus `client_pk`), `policy_snapshot` (enabled
policies at capture time), `config_snapshot` (`risk_weights`, `thresholds`,
`semantic_threshold`), `captured_at` and `snapshot_meta` (`snapshot_policy_count`,
`event_sha256`). Server-generated snapshot keys override caller-supplied keys; the
snapshot is not passed through generic text sanitization so policy regexes remain
replayable. Evidence `data` is capped at 64 KiB after sanitization.

Update body fields are optional, but `title`, `description`, `severity`, `status` and
`resolution_summary` cannot be `null` (`assigned_to: null` unassigns). Valid statuses:
`open`, `investigating`, `contained`, `resolved`, `closed`. Every status change appends
a `timeline` evidence record. Resolving or closing requires a non-blank
`resolution_summary` (stored or supplied in the same request); entering `resolved` or
`closed` sets `closed_at`, and reopening clears it. An empty update `{}` is a no-op with
no audit or timeline entry.

Evidence body: `evidence_type` (`note|request_event|evidence|timeline|control`;
`replay` is reserved for replay reports), `title`, `summary`, `ref_id`, `data`.
`request_event` evidence requires `ref_id` pointing to an existing request event (404
otherwise) and captures a fresh snapshot; other types require a non-blank title. Notes
and evidence are investigation records only — they never create gateway alerts, threats
or approvals.

**Sanitized in-memory replay.** `POST /replay` accepts an optional JSON body
`{"use_snapshot_policies": true, "include_current_policies": false,
"semantic_classifier_enabled": true}` (all fields optional; `{}` or no body uses the
defaults). It re-evaluates every `request_event` evidence item's stored sanitized
arguments in memory using the production pattern rules, optional local semantic
classifier, current tool registry access checks (missing server/tool fails closed with
`DET-100`), and the policy engine. Snapshot policies are reconstructed as detached
in-memory objects; current policies are added only when requested, deduplicated by id.
Rate-limit policies run against a fresh isolated in-memory counter seeded with one
request. Snapshot risk weights/thresholds are used when the snapshot is available;
otherwise the current configuration is used and reported as `"current"`. Missing
snapshots with no live event are reported as `status: "skipped"`; an incident with no
`request_event` evidence returns `422`.

Top-level response: `incident_id`, `replay_id` (the persisted `replay` evidence id),
`replayed_at`, `replay_count`, `last_replayed_at`, `mode`
(`"sanitized_in_memory_replay"`), `replayed_by`, `options`, `upstream_called: false`,
`gateway_state_changed: false`, `arguments_source`, `summary` (`events_total`,
`events_replayed`, `events_skipped`, `decision_changed`, `decision_unchanged`,
`original_decisions`, `replayed_decisions`, `transitions`, `risk_score_delta_total`),
`results` and `notes`. Each result carries the original recorded decision/risk, the
replayed decision/risk, findings, policy matches, six-factor `risk_breakdown`, ACL-only
`authorization` (`allowed`, `failure`, `reasons`), `policy_context` (`snapshot_used`,
`snapshot_available`, `snapshot_policy_count`, `current_policy_count`,
`fallback_to_current`, `policy_sources`, `config_source`, `rate_limit_isolation`) and
`semantic_classifier` usage metadata. The persisted replay evidence and timeline entry
carry only the summary/options — not the per-event result payload.

Replay never contacts an upstream MCP server, never consumes an approval, and never
writes request events, threats, alerts, approvals, policy versions or rate-limit entries.
It does persist the replay report as evidence, increments `replay_count`, updates
`last_replayed_at` and writes one `incident.replay` audit entry. Because replay uses
sanitized stored arguments, tool registry state, rules, tool baselines and the semantic
classifier from the current environment, it is an analyst aid rather than a guarantee of
the production decision. Results are not broadcast over WebSocket.

### Reports

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/reports` | `reports:read` |
| GET | `/api/v1/reports/{report_type}` | `reports:read` |

All roles hold `reports:read`. `GET /api/v1/reports` returns the report catalog.
`report_type` is `executive`, `incidents` or `evaluations`. Reports are generated
on demand from database state and are not persisted.

- `executive` (`format=json|markdown`, `hours` 1–720, default 24): traffic in the
  selected time window (decisions, risk levels, data origin, top primary
  categories, distinct clients/tools, average/max risk, average latency), current
  all-time incident, threat, alert and approval counts, configured control totals,
  behavioral analytics totals, the bundled MCPBench-Security dataset summary, the
  latest persisted test-split `full_mcpguard` run (if any), deterministic
  observations and notes. CSV is rejected with `422`.
- `incidents` (`format=json|markdown|csv`, `limit` 1–500, default 200): summary
  counts over **all** incidents plus a newest-first register limited to `limit`
  rows with evidence counts, replay counts, ownership and a `truncated` flag.
- `evaluations` (`format=json|markdown|csv`): dataset integrity summary and the
  latest completed persisted run per `(split, baseline)` in split order
  `test`, `validation`, `train` and baseline order, with metrics, latency,
  proposed-target checks and `targets_passed`. When no completed runs exist,
  `has_runs` is `false` and `message` explains the empty state.

`format=json` (default) returns the report payload directly. `format=markdown`
and `format=csv` return downloadable responses with `Content-Disposition`,
`Cache-Control: no-store`, `X-MCPGuard-Report-Type`, `X-MCPGuard-Report-Format`
and, for tabular reports, `X-MCPGuard-Report-Rows`. CSV exports are prefixed
with a UTF-8 BOM for spreadsheet compatibility and use LF line endings.
Markdown/CSV exports are audited as `report.export` with format, row count,
generation time and window/limit parameters; report bodies are never written to
the audit log. Reports summarize recorded deployment data and are not compliance
certifications.

### Models

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/models` | `models:read` |
| GET | `/api/v1/models/semantic` | `models:read` |
| GET | `/api/v1/models/behavior` | `models:read` |
| GET | `/api/v1/models/versions` | `models:read` |

Read-only inventory built from bundled artifacts, metadata and database rows; no
metrics are computed on request.

- `/models` combines summary items for the semantic classifier and behavioral
  baselines, the latest completed test-split `full_mcpguard` evaluation highlight
  (or `null`) and notes.
- `/models/semantic` reports the classifier's model version (`semantic-v1.1.0`),
  threshold (`0.55`), high-confidence threshold (`0.85`), `SEM-001` action policy
  (probabilistic evidence only: monitor below `0.85`, `require_approval` at or
  above `0.85`; never an autonomous block), artifact SHA-256 comparison, training
  dataset summary, feature configuration, metrics and informative features. A
  missing artifact reports `available: false` with `load_error`.
- `/models/behavior` reports the hybrid Isolation Forest scoring schema
  (`hybrid_iforest_deviation_v1`), model-version prefix (`iforest-v1.1.0`),
  thresholds, causal feature names, training-data constraints, profile counts
  (`active`, `cold_start`, drift) and registered versions. Accepts
  `version_limit` 1–200 (default 50).
- `/models/versions` lists `model_versions` rows newest first with recomputed
  artifact integrity (`exists`, `sha256`, `expected_sha256`, `sha256_matches`)
  and repository-relative `models/...` paths. Accepts `model_type` and `limit`
  1–200. A missing or tampered behavioral artifact degrades to `cold_start` at
  scoring time.

### Sandbox

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/sandbox/status` | `sandbox:read` |
| POST | `/api/v1/sandbox/execute` | `sandbox:execute` (administrators only) |

The optional Docker sandbox is **fail-closed** and disabled by default
(`SANDBOX_ENABLED=false`). `GET /status` accepts `fresh=true` to bypass the
short-lived (10 s) Docker probe cache and returns `enabled`, `docker`
(`cli_found`, `daemon_reachable`, `server_version`), `image` (`name`,
`present`), `limits`, `execution_available`, `fail_closed: true`, a
human-readable `reason` and notes. `execution_available` is true only when the
sandbox is enabled, the Docker daemon is reachable and the configured image is
already present locally (images are never pulled automatically). Every
disabled or unavailable reason includes "No code was executed."

`POST /execute` body: `{"code": "<python source>", "timeout_seconds": 1..120}`
(`code` 1–20,000 characters). Only administrators hold `sandbox:execute`; other
roles receive `403`. When the sandbox is unavailable the endpoint returns `503`
with the fail-closed reason and executes nothing. When available, the snippet is
sent on stdin to `docker run ... <image> python -I -` inside a disposable
container with:

- `--network none`, read-only root filesystem, `--cap-drop ALL`,
  `--security-opt no-new-privileges` and `--user 65534:65534`;
- `--memory`, `--cpus`, `--pids-limit` from settings and a small `noexec`,
  `nosuid` `/tmp` tmpfs;
- a host-enforced wall-clock timeout (the requested timeout is clamped to
  `SANDBOX_TIMEOUT_SECONDS`); on timeout the CLI process is killed and
  `docker kill <name>` is attempted.

Program code is never placed in the Docker argument list, a shell, logs or the
audit trail. Each real execution attempt audits `sandbox.execute` with the code
SHA-256 and byte length, timeout, exit code, duration, timeout flag and image
(never the code or output). Responses contain `executed`, `timed_out`,
`exit_code`, `duration_ms`, `timeout_seconds`, `stdout`/`stderr` (16,000-character
cap with truncation flags), `code_sha256`, `code_bytes`, `container`, `isolation`
and notes. `stdout`/`stderr` are untrusted text and must not be rendered as HTML.
The sandbox reduces risk but is not a hardened multi-tenant isolation boundary;
see `docs/LIMITATIONS.md`. Live Docker execution has not been verified against a
Docker daemon in the delivery environment; automated tests mock availability.

### Audit logs

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/audit-logs` | `audit:read` |
| GET | `/api/v1/audit-logs/export` | `audit:read` |
| GET | `/api/v1/audit-logs/{log_id}` | `audit:read` |

Filters: `action`, `actor`, `resource_type`, `outcome` (`success|failure`), `q`,
`start`, `end`, page, page_size. Export supports `format`. The export action is
recorded after rows are materialized so the trail is complete.

### Security Lab

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/lab/cases` | `research:read` |
| POST | `/api/v1/lab/run` | `lab:run` |
| GET | `/api/v1/lab/latest` | `research:read` |
| GET | `/api/v1/lab/runs` | `research:read` |
| GET | `/api/v1/lab/runs/{run_id}` | `research:read` |

Run body: `{"categories": ["prompt_injection"]}` or `{}` for the full active corpus.
The run uses real detection/policy/risk code against an isolated in-memory registry and
mock responses. Results are `data_origin: "security_lab"` and never create request
events, threats or WebSocket messages. A run with no matching active cases returns
`409`.

### Evaluation lab (MCPBench-Security)

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/evaluations/overview` | `evaluations:read` |
| GET | `/api/v1/evaluations/datasets` | `evaluations:read` |
| GET | `/api/v1/evaluations/dataset` | `evaluations:read` |
| POST | `/api/v1/evaluations/runs` | `evaluations:write` |
| GET | `/api/v1/evaluations/runs` | `evaluations:read` |
| GET | `/api/v1/evaluations/runs/{run_id}` | `evaluations:read` |
| GET | `/api/v1/evaluations/runs/{run_id}/export` | `evaluations:read` |

The bundled dataset is MCPBench-Security `1.0.0` (80 authored scenarios, SHA-256
verified against the manifest; a stored dataset whose hash does not match returns
`409`). `GET /overview` accepts `split=train|validation|test|all`; `GET /dataset`
persists the dataset lazily and accepts `split`, `limit` (1–200) and `offset`.
`POST /runs` body: `{"split": "test", "baselines": ["full_mcpguard", ...]}` (baseline
order: `rules_only`, `classifier_only`, `policies_classifier`,
`policies_classifier_graph`, `full_mcpguard`); it runs the real benchmark harness,
persists per-scenario results as `data_origin: "evaluation"` and audits
`evaluation.run.create`. Run exports accept `format=json|csv|markdown` and audit
`evaluation.run.export`. See `docs/BENCHMARK.md` for the committed test-split results
and known failures.

### Research Analytics

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/research/overview` | `research:read` |
| POST | `/api/v1/research/benchmark` | `lab:run` |
| GET | `/api/v1/research/dataset` | `research:read` |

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
| GET | `/api/v1/settings` | `policies:write` |
| PUT | `/api/v1/settings/{key}` | `policies:write` |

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
| GET | `/api/v1/roles` | `users:write` |
| GET | `/api/v1/users` | `users:write` |
| POST | `/api/v1/users` | `users:write` |
| PATCH | `/api/v1/users/{user_id}` | `users:write` |
| GET | `/api/v1/clients` | `clients:read` |
| POST | `/api/v1/clients` | `clients:write` |
| PATCH | `/api/v1/clients/{client_id}` | `clients:write` |
| POST | `/api/v1/clients/{client_id}/rotate-key` | `clients:write` |

User create: `email`, `full_name`, `password` (≥10 chars), `role`. Update: full_name,
password, role, `is_active`. Client create: `name`, `description`, `role`; update adds
`is_active`. Deactivating a client invalidates its gateway credential immediately.
Rotating a key returns the new plaintext key once.

### Alerts and detection rules

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/alerts` | `threats:read` |
| GET | `/api/v1/alerts/summary` | `threats:read` |
| GET | `/api/v1/alerts/{alert_id}` | `threats:read` |
| POST | `/api/v1/alerts/{alert_id}/acknowledge` | `threats:write` |
| GET | `/api/v1/detection-rules` | `policies:read` |
| GET | `/api/v1/detection-rules/{rule_pk}` | `policies:read` |
| PATCH | `/api/v1/detection-rules/{rule_pk}` | `policies:write` |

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

1. `POST /api/v1/auth/ws-ticket` with the dashboard session.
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

`data_origin` is present on events, evaluation and lab outputs. `live` means an actual
gateway call or administrative action. `security_lab` means isolated synthetic Security
Lab evaluation; `evaluation` marks MCPBench-Security benchmark rows (which never create
request events, threats or alerts). The API never invents `live` request, threat, alert
or research records.

## Error status summary

| Status | Meaning |
| --- | --- |
| 400 | Malformed request body. |
| 401 | Missing/invalid credential; expired session. |
| 403 | Authenticated but lacks permission, or session bound to another credential. |
| 404 | Resource not found. |
| 409 | State conflict (expired/consumed approval, no lab cases, referenced policy, stored evaluation dataset hash mismatch). |
| 422 | Validated input violates schema/limits, invalid report type/parameters, executive report CSV export requested, or incident resolution/closure lacks a resolution summary; generic details only. |
| 429 | Login throttling or gateway auth-failure burst. |
| 500 | Unexpected server error; details remain in server logs. |
| 503 | Backend/auth dependency unavailable, MCPGuard API unreachable from the proxy, dataset unavailable, Neo4j sync requested while unconfigured, or sandbox execution disabled/unavailable/failed to start. |

Inspect the live schema at <http://127.0.0.1:8000/openapi.json> for the authoritative
current shape.
