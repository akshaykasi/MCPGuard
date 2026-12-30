# Security policy and security model

MCPGuard is a security-sensitive research project. This document describes the implemented security model, credential handling, deployment expectations and how to report a vulnerability. It does not replace the threat model ([THREAT_MODEL.md](THREAT_MODEL.md)), the coordinated disclosure policy ([DISCLOSURE.md](DISCLOSURE.md)), the incident response playbook ([INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md)) or the limitations ([LIMITATIONS.md](LIMITATIONS.md)).

## Supported versions

This release line is **0.1.x**. It is pre-1.0 research software with no long-term support commitment. Security fixes target the current release; older snapshots are not maintained. Always deploy a reviewed build and track dependency updates.

## Reporting a vulnerability

**Do not open a public issue for a suspected vulnerability.**

Use the private security-reporting channel provided by the repository host where you obtained MCPGuard (for example, a private GitHub security advisory). If the project was delivered without a private channel, contact the maintainer directly through the channel used to deliver it. There is no public security email address, bug bounty or guaranteed response SLA in this repository. The full coordinated disclosure process is in [DISCLOSURE.md](DISCLOSURE.md).

Please include:

- affected version/commit and deployment mode (SQLite or PostgreSQL, Docker or manual);
- the affected endpoint or component (`/api/v1/*` — legacy `/api/*` alias, `/mcp/gateway`, `/ws/security-events`, frontend, scripts, MCP servers, evaluation/incident replay, sandbox);
- prerequisites and a minimal reproduction;
- observed impact and whether live traffic, credentials or personal data may have been exposed;
- sanitized logs or proof-of-concept data.

Do not include real credentials, API keys, personal data or production database dumps. Use the synthetic lab corpus, benchmark scenarios or your own test data. If a real secret may have been exposed, rotate it first and say so in the report.

Maintainers will validate the report, assess affected versions and coordinate a fix and disclosure. Good-faith research that avoids privacy violations, service disruption and data destruction is welcome. This project does not authorize testing against systems you do not own or have permission to test.

## Security model

MCPGuard sits between MCP clients and upstream MCP servers. It has two external surfaces plus the dashboard proxy:

| Surface | Credential | Boundary |
| --- | --- | --- |
| Dashboard REST API `/api/v1/*` (hidden legacy alias `/api/*`) | JWT bearer or HttpOnly cookie | Signature, expiry, active user, per-route RBAC. |
| MCP gateway `/mcp/gateway` | `mcp_...` API key | SHA-256 lookup, active client, role/tool ACL, session binding. |
| WebSocket `/ws/security-events` | One-time ticket | Origin check, expiry, single use, active user. |
| Next.js dashboard | Session cookie presence gate | UX redirect only; FastAPI re-authenticates every request. |

### Security invariants

1. No tool call is forwarded before transport authentication, registry lookup, authorization checks, schema validation and policy evaluation complete.
2. A hard authorization failure or a `block` policy cannot be rescued by a low risk score. Deny overrides.
3. An approval is single-use and bound to the client, server, tool and exact canonical arguments.
4. Approval-required responses and high-risk tool output are withheld, not returned with a warning.
5. Known secrets and personal data are masked before persistence, export and WebSocket broadcast.
6. Only enabled, baseline-approved tools on enabled/trusted servers appear in the gateway tool list.
7. The semantic classifier never blocks autonomously; it contributes `SEM-001` evidence only (monitor below 0.85, `require_approval` at ≥ 0.85). A missing or unreadable classifier artifact degrades to deterministic rules.
8. Behavioral findings (`BEH-001`) never block autonomously and fail safe to `cold_start` if a profile or artifact is missing, tampered or unreadable. The graph engine is deterministic and evidence paths are recorded.
9. Security Lab (`security_lab`) and MCPBench-Security (`evaluation`) execution never creates live request events, threats, alerts or WebSocket messages, and never contacts upstream tools.
10. Incident replay is sanitized, in memory and side-effect free: it does not call upstream tools and does not create request events, threats, alerts, approvals, policy versions or rate-limit state. Replay reports persist only as incident evidence and audit rows.
11. The Docker sandbox is disabled by default and fails closed: when disabled, unavailable, missing its local image or unable to start, no code is executed and the caller receives an explicit response (`503`).
12. Administrative and security-relevant actions are written to audit logs.

These are application-level invariants. They do not survive a compromised host, database administrator or dependency.

## Credential and secret handling

### Dashboard users

- Passwords are hashed with **bcrypt cost 12**; a minimum length of 10 characters is enforced. Plaintext passwords are never stored or logged.
- A successful login issues an HS256 JWT (`ACCESS_TOKEN_MINUTES`, default 480) and sets the `mcpguard_access_token` cookie.
- In production the cookie is `HttpOnly`, `Secure` and `SameSite=Lax`, scoped to `/`. Browser JavaScript cannot read it. The frontend login route returns only the user and expiry to the browser, not the token.
- The API also accepts `Authorization: Bearer <jwt>` for scripted use. Bearer tokens are not written to browser storage by the dashboard.
- Logout clears the cookie. There is no server-side token revocation list; a stolen token remains valid for an active user until expiry. Deactivate the user or rotate `JWT_SECRET` to invalidate access.
- Failed logins are throttled per source+email after `FAILED_AUTH_THRESHOLD` failures in a minute, return a generic error to avoid account enumeration and are audited. There is no permanent account lockout.
- RBAC permissions are enforced on every dashboard request from the current database user record, not only from JWT claims. Role changes and deactivation take effect on the next request.

### MCP client API keys

- Keys must start with `mcp_` and be at least 32 characters. Generation uses `secrets.token_urlsafe(36)`.
- Only a SHA-256 hash and a short prefix are stored. The plaintext key is returned once at creation and once at rotation; it cannot be recovered later.
- Keys are long-lived bearer credentials. Deactivating a client invalidates its key immediately on the next request. Rotating a key invalidates the old key.
- The gateway authenticates every HTTP request, including session continuation requests. A session ID presented with a different credential returns `403`.
- Credential failures are rate-limited and sampled into audit logs to prevent unauthenticated log flooding. A threshold crossing creates a high-severity alert.
- Do not place MCP keys in URLs, query strings, browser storage or source control. Configure reverse proxies not to log the `Authorization` header.

### WebSocket tickets

- The dashboard obtains a short-lived JWT ticket (`WS_TICKET_SECONDS`, default 60) from `POST /api/v1/auth/ws-ticket`.
- The ticket is single-use; replay is rejected. The used-ticket set is in-process.
- The WebSocket handshake checks the `Origin` header against `CORS_ORIGINS` and revalidates that the user is still active.
- Only `ping` messages are accepted from the client; tool output is never sent over the socket.

### Upstream MCP servers

- Stdio entrypoints must be existing Python files under `ALLOWED_SERVER_ROOT`. The backend launches them with `sys.executable` and a minimal environment that excludes `JWT_SECRET`, database credentials and other backend secrets.
- Streamable HTTP URLs must use `http`/`https`, have no embedded credentials and match an exact hostname in `ALLOWED_HTTP_SERVER_HOSTS`. Private/link-local IP literals are rejected unless allowlisted by hostname.
- The MCP SDK follows redirects only within the endpoint origin; cross-origin redirects fail closed.
- Stdio children run as the backend OS user. This is **not** an OS sandbox. A malicious allowlisted server can read what that user can read. Use a dedicated user, filesystem permissions, containers and egress controls.
- Upstream authentication headers, OAuth and custom client certificates are not supported in this release.

### Model artifacts and derived data

- `MODEL_DIR` (default `./models`) contains the committed semantic classifier artifact (`semantic_classifier_v1.joblib` + `.meta.json`) and runtime behavioral artifacts under `models/behavior/` (git-ignored). Treat the directory as a security-sensitive asset: writable only by the backend service account and readable by administrators.
- The semantic classifier loader validates artifact structure and reports unavailable on errors. Behavioral profiles verify artifact SHA-256 and status; tampered or missing artifacts are not scored and fall back to `cold_start`.
- Per-client behavioral profiles and anomaly assessments are derived from live allowed completed events. Do not expose the database to untrusted users; feature summaries can reveal client activity patterns.
- `experiments` and benchmark artifacts (`evaluation/results/`) contain synthetic scenario data only and no live traffic.

### Neo4j sync

- Neo4j is optional and opt-in (`NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, `NEO4J_DATABASE`). NetworkX in the database is the source of truth; sync is an explicit administrator action (`POST /api/v1/graph/sync`, audited).
- The sync pushes the projected graph (server/tool/client/resource nodes and edges) to Neo4j; it does not pull data back or execute arbitrary Cypher from users.
- Live Neo4j sync was **not** verified in this environment. Protect Neo4j credentials as database secrets and restrict network reachability.

### Docker sandbox

- Disabled by default (`SANDBOX_ENABLED=false`). Requires a locally present image (`SANDBOX_IMAGE`); the runner never pulls images.
- Fail-closed: missing CLI/daemon/image or disabled flag returns an explicit reason and `503`; no code runs and no audit row is written for unavailable attempts.
- When enabled and available (administrator-only `POST /api/v1/sandbox/execute`): code is sent to `python -I -` on stdin (never interpolated into the Docker argv or a shell); container runs with `--network none`, read-only root filesystem, all capabilities dropped, `no-new-privileges`, non-root `65534:65534`, memory/CPU/PID limits, tmpfs `/tmp` with `noexec,nosuid`, and a host-enforced timeout with best-effort `docker kill`.
- Code and output are never logged in audit rows; audit records include code SHA-256, byte count, timeout, exit status, duration and image.
- Output is untrusted text. It is not a hardened multi-tenant isolation boundary, and live execution was **not** verified against Docker in this environment.

### Secrets at rest and in logs

- `.env` is git-ignored; `*.db` files and runtime behavior artifacts are ignored. Never commit generated secrets. The CI secret-hygiene check rejects tracked `.env*` files (except `.env.example`), database variants and `models/behavior/`; a local scan of tracked files found no real credentials (only synthetic test/demo fixtures).
- Known secret formats (API keys, private keys, JWTs, bearer tokens, connection strings, credential assignments) and sensitive field names are masked before persistence, export and WebSocket broadcast. PII formats are masked as well.
- Masking is deterministic and independent of detection-rule toggles so disabling a detector cannot disable sanitization. It is pattern-based and can miss unknown formats or context-dependent data.
- Incident evidence snapshots keep detached policy documents (including matching regexes) to support replay, and sanitized event snapshots. Access to incidents and exports is RBAC-controlled and audited.
- Application-level encryption at rest is not implemented. Use encrypted volumes, managed-database encryption, restricted backups and database access controls.
- The application does not intentionally log request bodies, passwords, API keys or sandbox code. Validation errors are generic and do not echo submitted values. Review reverse-proxy and orchestrator logging before production.

## Authorization and enforcement

### RBAC

Roles are seeded as:

| Role | Scope |
| --- | --- |
| `administrator` | `*` — all management and configuration routes. |
| `security_analyst` | Dashboard/events/threats read, threat triage, policy read/evaluate, approvals read/decide, audit read, research read, lab run, servers/tools/clients read, graph/behavior/evaluations/incidents read, behavior write, evaluations write, incident write and replay, reports/models/sandbox read. |
| `developer` | Dashboard/events/threats read, policy read/evaluate, research read, lab run, servers/tools/approvals/clients read, graph/behavior/evaluations/incidents read, evaluations write, reports/models/sandbox read. No writes to servers, tools, policies, users or clients. |
| `viewer` | Read-only dashboard/events/threats/policies/research/servers/tools/approvals/graph/behavior/evaluations/incidents/reports/models/sandbox read only. |

Tool access is separate from dashboard RBAC. A dashboard role does not grant MCP tool access; tool ACLs are explicit role/client allowlists, and an empty allowlist denies everyone.

### MCP gateway controls

- Registry lookup is default-deny. The server must be enabled and trusted; the tool must be enabled and baseline-approved.
- The tool's role ACL and client ACL are checked. A viewer/read-only posture check blocks mutating tools. Argument size and metadata fingerprint are checked.
- Deny-overrides policy evaluation runs in descending priority. Argument patterns, sensitive operations, role permissions, server restrictions and data-access rules are enforced before forwarding.
- JSON Schema validation runs before the call. Requests and inspected responses are bounded; upstream calls have a timeout and are never silently retried.
- Hybrid inspection runs lexical rules, the local semantic classifier (request and response scopes), causal graph analysis and optional behavioral scoring. Findings contribute risk or approval recommendations; only deterministic hard controls block.
- Response inspection can withhold high-risk output. PII/secret redaction is applied before content is returned and logged.
- Approvals are exact-argument, expiring and single-use. Consumption is an atomic database update before forwarding.

## Data protection and audit

- Request evidence is sanitized and stores decision, risk breakdown, findings, policy matches and latency. The UI labels data origin (`live`, `security_lab`, `evaluation`).
- Security Lab and Evaluation Lab results are synthetic, isolated and never broadcast as live events.
- Audit logs cover authentication, administrative changes, approvals, exports, evaluation runs, incident actions/replays, report exports, behavior training and sandbox attempts. Export actions are recorded after rows are materialized or materials are generated.
- Audit and evidence rows are append-only by application behavior, not immutable at the database level. A database administrator can alter them. There is no hash chain, WORM storage or external SIEM forwarding.
- Retention is configurable and applied by an audited maintenance command. It deletes only configured record classes, preserves threats and approvals, and clears optional links to removed events.
- Backups contain configuration, model artifacts and evidence. Protect them with the same access controls as the database and test restores.

### Browser protections

- React escapes rendered content; the dashboard does not use `dangerouslySetInnerHTML` for operational data.
- The backend sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and a restrictive `Permissions-Policy`.
- CORS is restricted to configured origins and credentials are allowed only for those origins.
- The session cookie is `SameSite=Lax`, which blocks cookies on cross-site POST requests. There is **no separate CSRF token**; do not weaken the cookie policy or add cross-origin state-changing endpoints without adding CSRF protection.
- The application does not set a Content-Security-Policy or HSTS. Add HSTS at the reverse proxy and test a CSP before enforcing it. See [DEPLOYMENT.md](DEPLOYMENT.md).
- No MFA, SSO, SCIM or self-service password reset is implemented. Compromised dashboard credentials are a full compromise of that role's permissions.

## Deployment responsibilities

MCPGuard is one control among several. Production operators must:

- terminate TLS and serve only HTTPS; Secure cookies require it;
- expose only the reverse proxy, not PostgreSQL, Neo4j or port 8000, to untrusted networks;
- run the backend as a dedicated non-root user with a minimal filesystem and network egress allowlist; restrict write access to `MODEL_DIR`;
- keep `ALLOWED_SERVER_ROOT` and `ALLOWED_HTTP_SERVER_HOSTS` minimal and reviewed;
- remove the demo client key before production seeding, or deactivate the client;
- use unique secrets, a secret manager and least-privilege database credentials;
- run exactly one backend process (sessions, rate limits, WebSocket hub and ticket replay are in-process);
- back up and restore-test the database and model artifacts; schedule retention;
- monitor audit logs, pending approvals, auth-failure alerts and disk usage;
- scan dependencies/images, pin versions and maintain an SBOM/image-signing process externally;
- validate Docker Compose, PostgreSQL, Neo4j sync and sandbox execution in staging before production;
- add WAF/DDoS protection, network policy, OS sandboxing and SIEM forwarding as required by the environment.

The full checklist is in [DEPLOYMENT.md](DEPLOYMENT.md#11-security-hardening-checklist).

## Incident response

If you suspect a compromise, follow [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md). In short:

1. **Contain.** Disable the affected MCP client or server in the dashboard. If the backend host is suspect, remove it from the network and stop the service.
2. **Rotate.** Rotate exposed MCP keys, dashboard passwords and the JWT secret. Rotating the JWT secret signs out every dashboard session. Rotate any upstream or Neo4j credentials the affected tools or sync could reach.
3. **Preserve.** Snapshot the database, audit logs, model artifacts, reverse-proxy logs and relevant container/host logs before cleanup. Create or update an incident record with evidence snapshots and use sanitized replay for investigation; do not run retention until the investigation is complete.
4. **Investigate.** Review audit logs, request events, approval decisions, baseline changes, graph/behavior evidence, replay evidence and upstream tool activity around the incident window. Check for unauthorized exports, evaluation runs, configuration changes or sandbox attempts.
5. **Recover.** Rebuild from trusted images, restore a verified backup if needed, re-approve baselines, verify model artifact integrity, and verify health, gateway auth and one allowed/blocked call before reconnecting clients.
6. **Notify.** Follow your organization's legal, privacy and contractual obligations. MCPGuard does not provide notification or compliance workflows.

Preserve evidence in a way that does not copy real secrets into tickets or chat. Redact credentials and personal data from reports.

## Secure development and quality gates

- Backend logic is typed Python with SQLAlchemy async sessions; validation is centralized in Pydantic schemas.
- Backend tests cover authentication, approvals, gateway enforcement, policy semantics, semantic detection, graph analysis, behavioral analytics, benchmark integrity, incident replay, reports/models/sandbox/health, lab isolation, masking and management workflows. Current local result: **82 passed**, **85% coverage** (gate 80%).
- Static analysis: **Ruff** clean, **Bandit** clean (`-ll`), **Semgrep** (`p/python`, `p/typescript`, `p/secrets`) clean locally. Semgrep is **not** in backend requirements because it pins an incompatible `mcp` dependency; it runs from an isolated tool environment and in a dedicated CI job.
- Frontend: TypeScript `tsc --noEmit` clean, ESLint 0 errors, 0 warnings (`--max-warnings=0`), **Vitest 11 files / 92 tests passed**, **Playwright 23 tests passed** across 4 specs, production Next.js build passed.
- Clean-clone verification of commit `0548c8d` (fresh local clone with 334 tracked files and no ignored artifacts) passed backend 82 tests / 85.06% coverage, Ruff/Bandit, frontend `npm ci` + lint (`--max-warnings=0`) + tsc + 92 Vitest tests + production build + 23 Playwright tests, and secret checks.
- Real MCP gateway suite (`scripts/verify_gateway.py`) 21/21 checks; synthetic demo workflow (`scripts/demo_workflow.py`) 31/31 checks.
- Dependencies are pinned in `backend/requirements.txt` and `frontend/package-lock.json`. No SBOM, image signing or blocking Python dependency vulnerability audit is included.
- CI workflows in `.github/workflows/ci.yml` encode backend lint/Bandit/pytest+coverage, Semgrep, frontend lint (`--max-warnings=0`)/typecheck/Vitest/build, Playwright E2E, dependency/secret hygiene and container builds. The workflow YAML, structure, referenced paths/scripts and local command equivalents were validated locally on 2026-12-29 (`actionlint` unavailable). On GitHub, run #2 ([52688646957](https://github.com/akshaykasi/MCPGuard/actions/runs/52688646957), commit `cbd81b8`) passed all six jobs, including both build-only container images; the E2E job is pinned to `ubuntu-24.04` because Playwright 1.55 does not support Ubuntu 26.04.
- Security-relevant defaults are conservative: HTTP upstreams are denied unless allowlisted, stdio entrypoints are confined to a root, tool access is default deny, semantic/behavior models never block alone, sandbox is disabled and fail-closed, and production startup rejects a missing JWT secret or default admin password.
- This project does not claim independent review. Treat new detection rules, policy changes, model artifacts and upstream registrations as code changes requiring review and regression testing.

## Out of scope

The following are outside the security claims of this release:

- protecting against a compromised backend host, container runtime, database administrator, reverse proxy or dependency;
- OS-level sandboxing or guaranteed isolation of upstream MCP tools at the OS level (the optional Docker snippet sandbox is not a hardened multi-tenant boundary);
- MFA, SSO, SCIM, fine-grained per-user tool authorization or multi-tenancy;
- autonomous model-based blocking, calibrated probabilities from semantic/behavioral/risk scores, or control of downstream agent behavior;
- guarantees that the semantic classifier, graph or behavioral engines detect all attacks or avoid false positives;
- DLP, LLM firewalls, WAF, DDoS protection or endpoint security;
- high availability, distributed rate limiting or cross-replica real-time delivery;
- compliance certification, data-residency guarantees or a formal audit program;
- live Docker Compose/container execution, PostgreSQL, Neo4j or sandbox execution (container images build in CI, but containers were not run locally).

See [LIMITATIONS.md](LIMITATIONS.md) for the full list and recommended compensating controls.
