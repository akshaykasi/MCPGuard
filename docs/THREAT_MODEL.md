# Threat model

This threat model covers MCPGuard as implemented in this repository. It is a
research-oriented security gateway, not a certified security boundary. Assumptions and
residual risk are stated explicitly.

## Assets

1. MCP tool execution capability on upstream servers.
2. Upstream credentials and any data accessible to upstream tools.
3. MCP client API keys and dashboard credentials.
4. Persisted request evidence, threat records and audit logs.
5. Security policy, detection rules, risk weights and baselines.
6. Integrity of the tool inventory and approval decisions.
7. Availability of the gateway and dashboard.

## Actors

| Actor | Capability |
| --- | --- |
| Legitimate MCP client | Holds a valid `mcp_` key and allowed role. |
| Malicious or compromised MCP client | Valid or stolen key, arbitrary arguments and call volume. |
| Malicious upstream MCP server | Controls tool descriptions, schemas, annotations and output. |
| Dashboard user | Holds a JWT with a role; may be over-privileged or compromised. |
| Network attacker | Can reach exposed HTTP services; may attempt credential stuffing, SSRF, DoS. |
| Content attacker | Controls untrusted tool output, documents or prompts consumed by an agent. |
| Insider / operator error | Misconfigures trust, ACLs, policies, retention or deployments. |

## Trust boundaries

```text
untrusted content / MCP client
        │
        ▼
┌──────────────────────────────┐
│ MCP transport + auth boundary│  bearer key, session binding, body limits
└──────────────┬───────────────┘
               ▼
┌──────────────────────────────┐
│ decision boundary            │  registry, ACL, policy, approval, schema
└──────────────┬───────────────┘
               ▼
┌──────────────────────────────┐
│ upstream process/network     │  allowlisted entrypoint/host, minimal env
└──────────────┬───────────────┘
               ▼
        untrusted tool output
               │
               ▼
┌──────────────────────────────┐
│ response inspection + redact │  before client/storage/broadcast
└──────────────┬───────────────┘
               ▼
      sanitized persistence / dashboard
```

The dashboard and API are a separate boundary: browser credentials are HttpOnly
cookies; FastAPI re-authenticates every request and enforces RBAC.

## Threats and mitigations

### T1 — Unauthorized MCP access

**Threat:** An attacker calls the gateway without a valid key, uses a deactivated key,
or reuses another client's `Mcp-Session-Id`.

**Mitigations:** Bearer authentication on every request; SHA-256 key lookup against
active clients only; format validation; explicit in-process session-owner checks plus
the SDK's authenticated-user binding; 403 on session mismatch; auth-failure auditing and
threshold-based 429/alerts; session idle expiry.

**Residual:** The session-owner map is in-process and bounded; a process restart clears
sessions. Compromise of the backend host can read live process state.

### T2 — Tool poisoning / rug pull (metadata integrity)

**Threat:** A server changes a tool description, schema or annotations after approval to
steer an agent or broaden accepted input.

**Mitigations:** Canonical SHA-256 fingerprint over name, description, input schema and
annotations; explicit baseline approval; metadata comparison on each discovery; changed
tools are disabled and produce a critical integrity finding; baseline history is
immutable; server trust requires a successful test and approved baseline.

**Residual:** Fingerprinting detects metadata change, not malicious behavior in an
unchanged implementation. A server can behave maliciously while keeping metadata
stable. Approval is a human trust decision.

### T3 — Unregistered or unapproved tool invocation

**Threat:** A client invents a tool name, calls a disabled tool, or reaches a server that
is not trusted.

**Mitigations:** Default-deny registry lookup; server enabled/trusted checks; tool
enabled/approved checks; qualified-name mapping to a registered server; only approved
tools appear in `tools/list`.

**Residual:** A compromised database can alter the registry. Database integrity and
access control are deployment responsibilities.

### T4 — Prompt injection in arguments or tool output

**Threat:** Text in arguments or upstream output instructs an agent to ignore policy,
exfiltrate secrets or call tools without approval. Evasion may use Unicode controls,
HTML entities or Base64.

**Mitigations:** Configurable lexical rules with normalization, hidden-control removal,
bounded Base64 decoding, evidence excerpts, severity/confidence scoring and response
inspection before content reaches the client. High-severity response findings withhold
the response. Tool output is documented as untrusted data.

**Residual:** Detection is heuristic and probabilistic. Novel phrasing, other languages,
long-context manipulation and semantic attacks can evade lexical rules. The gateway
does not execute or interpret model instructions; it cannot guarantee a downstream
agent will treat output as data.

### T5 — Sensitive data exposure

**Threat:** Secrets, PII or connection strings leak through arguments, responses,
events, audit logs, exports or WebSocket messages.

**Mitigations:** Independent deterministic masking for known secret formats, key-name
sanitization of structured values, PII redaction in responses when required, sanitized
evidence before persistence/broadcast/export, generic validation errors that do not echo
input, and no raw credential logging.

**Residual:** Pattern-based masking misses unknown formats and context-dependent PII.
Redaction can over- or under-match. Request-body PII is not silently rewritten; it is
governed by tool policy and may be stored sanitized only for known patterns.

### T6 — Confused deputy / excessive permissions

**Threat:** A low-privilege client invokes a powerful tool because the gateway or a tool
ACL is too broad.

**Mitigations:** Explicit role and client ACLs; empty ACL denies; viewer posture check
for mutating tools; seeded viewer read-only policy; deny-overrides policy engine;
sensitive-operation approvals; least-privilege recommendations in findings.

**Residual:** Administrators can misconfigure ACLs. There is no formal capability
calculus or automatic privilege-escalation proof.

### T7 — Approval replay or race

**Threat:** An approved call is replayed, concurrently executed twice, or reused with
different arguments.

**Mitigations:** Approval bound to client/server/tool and SHA-256 of canonical
arguments; expiry; atomic conditional update at consumption; second execution sees the
consumed state and is blocked; decision and execution window are audited.

**Residual:** The in-process rate limiter is not a distributed lock; the approval
consumption update is transactional in the database and is the authoritative guard.
Operators must protect database access.

### T8 — Policy bypass

**Threat:** A matching allow/monitor rule rescues a request that should be blocked, or
priority manipulation weakens enforcement.

**Mitigations:** Hard-coded deny-overrides aggregation: any `block` produces a block;
authorization failure always blocks; rate limits and tool-level controls are hard
constraints; policy changes are versioned and audited; dry-run evaluates the production
engine; drafts are explicit.

**Residual:** Policy authors can intentionally create permissive rules. The engine does
not prove policy intent. Administrators hold `policies:write` and are trusted.

### T9 — Command / argument injection and path abuse

**Threat:** Arguments contain destructive shell strings, traversal sequences, sensitive
paths or exfiltration destinations; an upstream tool concatenates them into commands.

**Mitigations:** Lexical rules for destructive operations, traversal, sensitive paths
and known drop services; tool argument restrictions (regex, denied field names, maximum
length, path confinement); JSON Schema validation before forwarding; research server
itself does not execute shell commands and confines reads to its sandbox.

**Residual:** The gateway cannot force an arbitrary upstream to treat arguments as data.
Tool implementation security remains the upstream's responsibility.

### T10 — SSRF via HTTP upstreams

**Threat:** An administrator registers an internal URL, or an attacker manipulates a URL
to reach metadata services or private networks.

**Mitigations:** Explicit hostname allowlist (`ALLOWED_HTTP_SERVER_HOSTS`); rejection of
embedded credentials; rejection of private/link-local IP literals unless explicitly
allowlisted by hostname; redirects are not followed by the upstream client; no default
HTTP upstreams.

**Residual:** An allowlisted hostname can resolve to private infrastructure (DNS
rebinding is a deployment concern). Egress filtering and network policy are required in
production.

### T11 — Rate-limit bypass / resource exhaustion

**Threat:** A client floods calls, oversized arguments or responses; failed auth floods
the audit table; sessions exhaust memory.

**Mitigations:** Sliding-window client/tool limits; blocked-burst findings; bounded
request body size; argument and response inspection bounds; bounded session manager;
bounded counter keys; auth-failure logging sampled and thresholded; upstream timeouts.

**Residual:** Counters and the WebSocket hub are single-process. An attacker spread
across replicas or process restarts evades limits. No global concurrency quota is
implemented beyond the SDK session limit.

### T12 — Evidence tampering / audit gaps

**Threat:** An attacker deletes or alters request events, audit records or baseline
history to hide activity, or an export is silently omitted from the trail.

**Mitigations:** Append-only application behavior for audit and baseline rows; sanitized
evidence; export audit recorded after materialization; retention is scoped and audited;
policies referenced by evidence cannot be deleted; threat aggregates survive sample
event deletion.

**Residual:** A database administrator can modify rows. There is no hash chain, WORM
storage or external SIEM forwarding in this release. Backups and database audit logging
are deployment controls.

### T13 — Dashboard session theft / XSS / CSRF

**Threat:** Script reads the JWT, or a malicious site submits state-changing requests.

**Mitigations:** JWT in HttpOnly, SameSite=Lax cookie; no token in browser JavaScript;
React escaping and no `dangerouslySetInnerHTML` usage in dashboard content; FastAPI
per-request RBAC; CORS restricted to configured origins; security headers
(`X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
`Permissions-Policy`); WebSocket origin check; CSP is not set by the app (see residual).

**Residual:** No explicit Content-Security-Policy is configured in this release. Add one
at the reverse proxy and review any future HTML rendering. A compromised browser or
same-origin XSS can still perform actions with the user's cookie.

### T14 — Lab contamination / false research claims

**Threat:** Synthetic lab results are mistaken for live evidence, or lab execution
reaches production systems.

**Mitigations:** Lab runner builds an in-memory synthetic server/tool registry; never
calls an upstream; mock responses only; `data_origin: security_lab`; no live events,
threats or WebSocket broadcasts; UI/API notes; separate lab pages and exports.

**Residual:** Operators can misinterpret exports. Research metrics are corpus-specific
and are not estimates of production performance.

### T15 — Supply chain / dependency compromise

**Threat:** A malicious dependency or container image compromises the gateway.

**Mitigations:** Pinned Python and npm dependencies with lockfiles; official MCP SDK;
minimal container users; no-new-privileges; health checks; `.dockerignore` excludes
local state and tests.

**Residual:** No SBOM, image signing, vulnerability scanner or automated dependency
update policy is included. Run these in CI for production.

### T16 — Misconfiguration and unsafe defaults

**Threat:** Production starts with development bootstrap, weak/empty secrets, demo key,
permissive CORS or an open database.

**Mitigations:** `JWT_SECRET` length validation; production requires a non-default
`ADMIN_PASSWORD`; template uses placeholders; demo key is optional; CORS defaults to
localhost; SQLite is local-only; Compose requires secrets via `${VAR:?}`; docs call out
hardening.

**Residual:** `AUTO_BOOTSTRAP` and demo data remain available if operators leave
development settings in production. Deployment review is mandatory.

## Security invariants

1. No tool call is forwarded before authentication, registry lookup, ACL checks and
   policy evaluation complete.
2. A hard authorization failure or `block` policy cannot be overridden by a low risk
   score.
3. An approval is single-use and bound to exact canonical arguments.
4. Approval-required responses and high-risk tool output are withheld, not returned with
   a warning.
5. Known secrets/PII are masked before persistence, export and broadcast.
6. Only enabled, baseline-approved tools on enabled/trusted servers appear in the
   gateway tool list.
7. Synthetic lab execution never creates live events or WebSocket messages.
8. Every state-changing administrative action is audited.

## Out of scope

- Protecting against a compromised backend host or database administrator.
- Guaranteeing the safety or correctness of arbitrary upstream MCP implementations.
- Semantic/model-level prompt-injection detection or guarantees about downstream agent
  behavior.
- Multi-tenant isolation inside one deployment.
- High-availability, distributed rate limiting or cross-replica real-time delivery.
- Compliance certification (SOC 2, ISO 27001, HIPAA, etc.).
- Malware sandboxing; the gateway proxies tool calls, it is not an OS sandbox.

See [LIMITATIONS.md](LIMITATIONS.md) for the operational consequences of these
boundaries.
