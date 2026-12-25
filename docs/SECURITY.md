# Security policy and security model

MCPGuard is a security-sensitive research project. This document describes the
implemented security model, credential handling, deployment expectations and how
to report a vulnerability. It does not replace the threat model
([THREAT_MODEL.md](THREAT_MODEL.md)) or the limitations
([LIMITATIONS.md](LIMITATIONS.md)).

## Supported versions

This release line is **0.1.x**. It is pre-1.0 research software with no long-term
support commitment. Security fixes target the current release; older snapshots are
not maintained. Always deploy a reviewed build and track dependency updates.

## Reporting a vulnerability

**Do not open a public issue for a suspected vulnerability.**

Use the private security-reporting channel provided by the repository host where
you obtained MCPGuard (for example, a private GitHub security advisory). If the
project was delivered without a private channel, contact the maintainer directly
through the channel used to deliver it. There is no public security email address,
bug bounty or guaranteed response SLA in this repository.

Please include:

- affected version/commit and deployment mode (SQLite or PostgreSQL, Docker or
  manual);
- the affected endpoint or component (`/api/*`, `/mcp/gateway`,
  `/ws/security-events`, frontend, scripts, container);
- prerequisites and a minimal reproduction;
- observed impact and whether live traffic, credentials or personal data may have
  been exposed;
- sanitized logs or proof-of-concept data.

Do not include real credentials, API keys, personal data or production database
dumps. Use the synthetic lab corpus or your own test data. If a real secret may
have been exposed, rotate it first and say so in the report.

Maintainers will validate the report, assess affected versions and coordinate a
fix and disclosure. Good-faith research that avoids privacy violations, service
disruption and data destruction is welcome. This project does not authorize
testing against systems you do not own or have permission to test.

## Security model

MCPGuard sits between MCP clients and upstream MCP servers. It has two external
surfaces plus the dashboard proxy:

| Surface | Credential | Boundary |
| --- | --- | --- |
| Dashboard REST API `/api/*` | JWT bearer or HttpOnly cookie | Signature, expiry, active user, per-route RBAC. |
| MCP gateway `/mcp/gateway` | `mcp_...` API key | SHA-256 lookup, active client, role/tool ACL, session binding. |
| WebSocket `/ws/security-events` | One-time ticket | Origin check, expiry, single use, active user. |
| Next.js dashboard | Session cookie presence gate | UX redirect only; FastAPI re-authenticates every request. |

### Security invariants

1. No tool call is forwarded before transport authentication, registry lookup,
   authorization checks and policy evaluation complete.
2. A hard authorization failure or a `block` policy cannot be rescued by a low
   risk score. Deny overrides.
3. An approval is single-use and bound to the client, server, tool and exact
   canonical arguments.
4. Approval-required responses and high-risk tool output are withheld, not
   returned with a warning.
5. Known secrets and personal data are masked before persistence, export and
   WebSocket broadcast.
6. Only enabled, baseline-approved tools on enabled/trusted servers appear in the
   gateway tool list.
7. Security Lab execution never creates live events or WebSocket messages.
8. Administrative and security-relevant actions are written to audit logs.

These are application-level invariants. They do not survive a compromised host,
database administrator or dependency.

## Credential and secret handling

### Dashboard users

- Passwords are hashed with **bcrypt cost 12**; a minimum length of 10 characters
  is enforced. Plaintext passwords are never stored or logged.
- A successful login issues an HS256 JWT (`ACCESS_TOKEN_MINUTES`, default 480) and
  sets the `mcpguard_access_token` cookie.
- In production the cookie is `HttpOnly`, `Secure` and `SameSite=Lax`, scoped to
  `/`. Browser JavaScript cannot read it. The frontend login route returns only the
  user and expiry to the browser, not the token.
- The API also accepts `Authorization: Bearer <jwt>` for scripted use. Bearer
  tokens are not written to browser storage by the dashboard.
- Logout clears the cookie. There is no server-side token revocation list; a
  stolen token remains valid for an active user until expiry. Deactivate the user
  or rotate `JWT_SECRET` to invalidate access.
- Failed logins are throttled per source+email after `FAILED_AUTH_THRESHOLD`
  failures in a minute, return a generic error to avoid account enumeration and
  are audited. There is no permanent account lockout.
- RBAC permissions are enforced on every dashboard request from the current
  database user record, not only from JWT claims. Role changes and deactivation
  take effect on the next request.

### MCP client API keys

- Keys must start with `mcp_` and be at least 32 characters. Generation uses
  `secrets.token_urlsafe(36)`.
- Only a SHA-256 hash and a short prefix are stored. The plaintext key is returned
  once at creation and once at rotation; it cannot be recovered later.
- Keys are long-lived bearer credentials. Deactivating a client invalidates its
  key immediately on the next request. Rotating a key invalidates the old key.
- The gateway authenticates every HTTP request, including session continuation
  requests. A session ID presented with a different credential returns `403`.
- Credential failures are rate-limited and sampled into audit logs to prevent
  unauthenticated log flooding. A threshold crossing creates a high-severity
  alert.
- Do not place MCP keys in URLs, query strings, browser storage or source control.
  Configure reverse proxies not to log the `Authorization` header.

### WebSocket tickets

- The dashboard obtains a short-lived JWT ticket (`WS_TICKET_SECONDS`, default 60)
  from `POST /api/auth/ws-ticket`.
- The ticket is single-use; replay is rejected. The used-ticket set is in-process.
- The WebSocket handshake checks the `Origin` header against `CORS_ORIGINS` and
  revalidates that the user is still active.
- Only `ping` messages are accepted from the client; tool output is never sent
  over the socket.

### Upstream MCP servers

- Stdio entrypoints must be existing Python files under `ALLOWED_SERVER_ROOT`.
  The backend launches them with `sys.executable` and a minimal environment that
  excludes `JWT_SECRET`, database credentials and other backend secrets.
- Streamable HTTP URLs must use `http`/`https`, have no embedded credentials and
  match an exact hostname in `ALLOWED_HTTP_SERVER_HOSTS`. Private/link-local IP
  literals are rejected unless allowlisted by hostname.
- The MCP SDK follows redirects only within the endpoint origin; cross-origin
  redirects fail closed.
- Stdio children run as the backend OS user. This is **not** an OS sandbox. A
  malicious allowlisted server can read what that user can read. Use a dedicated
  user, filesystem permissions, containers and egress controls.
- Upstream authentication headers, OAuth and custom client certificates are not
  supported in this release.

### Secrets at rest and in logs

- `.env` is git-ignored; `*.db` files are ignored. Never commit generated secrets.
- Known secret formats (API keys, private keys, JWTs, bearer tokens, connection
  strings, credential assignments) and sensitive field names are masked before
  persistence, export and WebSocket broadcast. PII formats are masked as well.
- Masking is deterministic and independent of detection-rule toggles so disabling a
  detector cannot disable sanitization. It is pattern-based and can miss unknown
  formats or context-dependent data.
- Application-level encryption at rest is not implemented. Use encrypted volumes,
  managed-database encryption, restricted backups and database access controls.
- The application does not intentionally log request bodies, passwords or API
  keys. Validation errors are generic and do not echo submitted values. Review
  reverse-proxy and orchestrator logging before production.

## Authorization and enforcement

### RBAC

Roles are seeded as:

| Role | Scope |
| --- | --- |
| `administrator` | `*` — all management and configuration routes. |
| `security_analyst` | Read dashboards/events/threats/policies/audit/research/servers/tools/clients; triage threats; decide approvals; run the lab; evaluate policies. |
| `developer` | Read dashboards/events/threats/policies/research/servers/tools/approvals/clients; evaluate policies; run the lab. No writes to servers, tools, policies, users or clients. |
| `viewer` | Read-only dashboard/events/threats/policies/research/servers/tools. |

Tool access is separate from dashboard RBAC. A dashboard role does not grant MCP
tool access; tool ACLs are explicit role/client allowlists, and an empty allowlist
denies everyone.

### MCP gateway controls

- Registry lookup is default-deny. The server must be enabled and trusted; the
  tool must be enabled and baseline-approved.
- The tool's role ACL and client ACL are checked. A viewer/read-only posture check
  blocks mutating tools. Argument size and metadata fingerprint are checked.
- Deny-overrides policy evaluation runs in descending priority. Argument patterns,
  sensitive operations, role permissions, server restrictions and data-access
  rules are enforced before forwarding.
- JSON Schema validation runs before the call. Requests and inspected responses are
  bounded; upstream calls have a timeout and are never silently retried.
- Response inspection can withhold high-risk output. PII/secret redaction is applied
  before content is returned and logged.
- Approvals are exact-argument, expiring and single-use. Consumption is an atomic
  database update before forwarding.

## Data protection and audit

- Request evidence is sanitized and stores decision, risk breakdown, findings,
  policy matches and latency. The UI labels data origin (`live` vs
  `security_lab`).
- Security Lab results are synthetic, isolated and never broadcast as live events.
- Audit logs cover authentication, administrative changes, approvals, exports and
  maintenance. Export actions are recorded after rows are materialized.
- Audit and evidence rows are append-only by application behavior, not immutable
  at the database level. A database administrator can alter them. There is no hash
  chain, WORM storage or external SIEM forwarding.
- Retention is configurable and applied by an audited maintenance command. It
  deletes only configured record classes, preserves threats and approvals, and
  clears optional links to removed events.
- Backups contain configuration and evidence. Protect them with the same access
  controls as the database and test restores.

### Browser protections

- React escapes rendered content; the dashboard does not use
  `dangerouslySetInnerHTML` for operational data.
- The backend sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer` and a restrictive `Permissions-Policy`.
- CORS is restricted to configured origins and credentials are allowed only for
  those origins.
- The session cookie is `SameSite=Lax`, which blocks cookies on cross-site POST
  requests. There is **no separate CSRF token**; do not weaken the cookie policy or
  add cross-origin state-changing endpoints without adding CSRF protection.
- The application does not set a Content-Security-Policy or HSTS. Add HSTS at the
  reverse proxy and test a CSP before enforcing it. See
  [DEPLOYMENT.md](DEPLOYMENT.md).
- No MFA, SSO, SCIM or self-service password reset is implemented. Compromised
  dashboard credentials are a full compromise of that role's permissions.

## Deployment responsibilities

MCPGuard is one control among several. Production operators must:

- terminate TLS and serve only HTTPS; Secure cookies require it;
- expose only the reverse proxy, not PostgreSQL or port 8000, to untrusted
  networks;
- run the backend as a dedicated non-root user with a minimal filesystem and
  network egress allowlist;
- keep `ALLOWED_SERVER_ROOT` and `ALLOWED_HTTP_SERVER_HOSTS` minimal and reviewed;
- remove the demo client key before production seeding, or deactivate the client;
- use unique secrets, a secret manager and least-privilege database credentials;
- run exactly one backend process (sessions, rate limits, WebSocket hub and ticket
  replay are in-process);
- back up and restore-test the database; schedule retention;
- monitor audit logs, pending approvals, auth-failure alerts and disk usage;
- scan dependencies/images, pin versions and maintain an SBOM/image-signing
  process externally;
- add WAF/DDoS protection, network policy, OS sandboxing and SIEM forwarding as
  required by the environment.

The full checklist is in [DEPLOYMENT.md](DEPLOYMENT.md#11-security-hardening-checklist).

## Incident response

If you suspect a compromise:

1. **Contain.** Disable the affected MCP client or server in the dashboard. If the
   backend host is suspect, remove it from the network and stop the service.
2. **Rotate.** Rotate exposed MCP keys, dashboard passwords and the JWT secret.
   Rotating the JWT secret signs out every dashboard session. Rotate any upstream
   credentials the affected tools could reach.
3. **Preserve.** Snapshot the database, audit logs, reverse-proxy logs and relevant
   container/host logs before cleanup. Do not run retention until the investigation
   is complete.
4. **Investigate.** Review audit logs, request events, approval decisions, baseline
   changes and upstream tool activity around the incident window. Check for
   unauthorized exports or configuration changes.
5. **Recover.** Rebuild from trusted images, restore a verified backup if needed,
   re-approve baselines, and verify health, gateway auth and one allowed/blocked
   call before reconnecting clients.
6. **Notify.** Follow your organization's legal, privacy and contractual
   obligations. MCPGuard does not provide notification or compliance workflows.

Preserve evidence in a way that does not copy real secrets into tickets or chat.
Redact credentials and personal data from reports.

## Secure development

- Backend logic is typed Python with SQLAlchemy async sessions; validation is
  centralized in Pydantic schemas.
- Frontend quality gates are ESLint and a production Next.js build.
- Backend tests cover authentication, approvals, gateway enforcement, policy
  semantics, lab isolation, masking and management workflows. The real MCP suite
  exercises the official SDK end to end.
- Dependencies are pinned in `backend/requirements.txt` and
  `frontend/package-lock.json`, but no automated vulnerability scan, SBOM or image
  signing is included.
- Security-relevant defaults are conservative: HTTP upstreams are denied unless
  allowlisted, stdio entrypoints are confined to a root, tool access is default
  deny, and production startup rejects a missing JWT secret or default admin
  password.
- This project does not claim independent review. Treat new detection rules,
  policy changes and upstream registrations as code changes requiring review and
  regression testing.

## Out of scope

The following are outside the security claims of this release:

- protecting against a compromised backend host, container runtime, database
  administrator, reverse proxy or dependency;
- OS-level sandboxing, malware analysis or guaranteed isolation of upstream tools;
- MFA, SSO, SCIM, fine-grained per-user tool authorization or multi-tenancy;
- semantic/model-level prompt-injection detection or control of downstream agent
  behavior;
- DLP, LLM firewalls, WAF, DDoS protection or endpoint security;
- high availability, distributed rate limiting or cross-replica real-time
  delivery;
- compliance certification, data-residency guarantees or a formal audit program;
- Docker/PostgreSQL/Supabase production validation in the original environment.

See [LIMITATIONS.md](LIMITATIONS.md) for the full list and recommended compensating
controls.
