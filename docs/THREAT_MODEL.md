# Threat model

This threat model covers MCPGuard as implemented in this repository. It is a
research-oriented security gateway, not a certified security boundary. Assumptions and
residual risk are stated explicitly.

## Assets

1. MCP tool execution capability on upstream servers.
2. Upstream credentials and any data accessible to upstream tools.
3. MCP client API keys and dashboard credentials.
4. Persisted request evidence, threat records, incident evidence snapshots, replay reports and audit logs.
5. Security policy, detection rules, risk weights, baselines and model artifacts (semantic classifier, behavioral profiles).
6. Integrity of the tool inventory, approval decisions and evaluation datasets/results.
7. Availability of the gateway, dashboard and optional Neo4j/sandbox integrations.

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
│ decision boundary            │  registry, ACL, schema, deny-overrides policy, approval
│ analytics boundary           │  rules + semantic classifier, graph GRP-001..004, behavior BEH-001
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
│ response inspection + redact │  rules + semantic classifier before client/storage/broadcast
└──────────────┬───────────────┘
               ▼
      sanitized persistence / dashboard / incident evidence / replay

Synthetic and derived boundaries (no upstream tool execution):
  Security Lab (security_lab)  ── in-memory registry, mock responses
  Evaluation harness (evaluation) ── detached registry, per-case copied state
  Incident replay              ── sanitized stored arguments, fresh isolated counters
  Docker sandbox (optional)    ── disabled by default, fail-closed, no network, read-only root
```

The dashboard and API are a separate boundary: browser credentials are HttpOnly
cookies; FastAPI re-authenticates every request and enforces RBAC. The optional Neo4j
sync is an outbound projection boundary from the backend (NetworkX remains source of
truth).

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
bounded Base64 decoding and bounded content caps; a local semantic classifier
(`SEM-001`, TF-IDF + logistic regression) adds probabilistic evidence on request and
response text but only recommends approval at ≥ 0.85 and never blocks alone; evidence
excerpts, severity/confidence scoring and response inspection before content reaches
the client. High-severity response findings withhold the response. Tool output is
documented as untrusted data.

**Residual:** Detection is heuristic and probabilistic. Novel phrasing, other languages,
long-context manipulation and semantic attacks can evade lexical rules and the
in-distribution classifier. The classifier is not an authorization mechanism and may
false-positive or false-negative; a missing artifact degrades to rules. The gateway does
not execute or interpret model instructions; it cannot guarantee a downstream agent will
treat output as data.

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
allowlisted by hostname; cross-origin redirects fail closed (the MCP SDK follows
redirects only within the endpoint origin); no default HTTP upstreams.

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

### T14 — Lab/evaluation contamination or false research claims

**Threat:** Synthetic lab or benchmark results are mistaken for live evidence, or
synthetic execution reaches production systems or mutates gateway state.

**Mitigations:** Security Lab builds an in-memory synthetic registry with mock responses;
the benchmark uses a detached in-memory registry and copied per-case state; neither
calls an upstream or creates live events/threats/alerts/WebSocket broadcasts. Data is
labelled `security_lab` or `evaluation`; stored evaluation datasets are SHA-verified
before runs; benchmark artifacts are reproducible and pinned in tests; UI/API notes and
separate pages/exports distinguish origins. Incident replay is sanitized and side-effect
free (see T20).

**Residual:** Operators can still misread or over-generalize exports and metrics.
Corpora are small, authored and synthetic; benchmark and Security Lab metrics are not
estimates of production performance and not all proposed targets are met.

### T15 — Supply chain / dependency compromise

**Threat:** A malicious dependency or container image compromises the gateway.

**Mitigations:** Pinned Python and npm dependencies with lockfiles; official MCP SDK;
minimal container users; no-new-privileges; health checks; `.dockerignore` excludes
local state and tests. Ruff, Bandit and Semgrep checks and pytest coverage run locally
and are encoded in CI; dependency/secret hygiene jobs exist in CI. Model artifacts are
loaded locally with integrity/availability checks.

**Residual:** Python dependency audit is non-blocking (`pip-audit || true`) and npm audit
is critical-only; no SBOM, image signing or provenance attestation is included. GitHub
Actions CI executes the workflow and run #2
([52688646957](https://github.com/akshaykasi/MCPGuard/actions/runs/52688646957)) passed
all six jobs, but container images are build-only (not pushed) and `actionlint` was
unavailable locally. Treat dependency gates, SBOM and image signing as production
hardening.

### T16 — Misconfiguration and unsafe defaults

**Threat:** Production starts with development bootstrap, weak/empty secrets, demo key,
permissive CORS or an open database.

**Mitigations:** `JWT_SECRET` length validation; production requires a non-default
`ADMIN_PASSWORD`; template uses placeholders; demo key is optional; CORS defaults to
localhost; SQLite is local-only; Compose requires secrets via `${VAR:?}`; docs call out
hardening.

**Residual:** `AUTO_BOOTSTRAP` and demo data remain available if operators leave
development settings in production. Deployment review is mandatory.

### T17 — Classifier evasion or model artifact tampering

**Threat:** An attacker crafts text that evades the semantic classifier, replaces
`models/semantic_classifier_v1.joblib`/metadata, or corrupts behavioral artifacts to
suppress or spoof findings.

**Mitigations:** Deterministic policies, ACLs and rules remain the enforcement controls;
`SEM-001` never blocks alone; missing/corrupt semantic artifacts degrade to rules;
behavior artifacts are SHA-256 verified, profiles fall back to `cold_start` when
tampered/missing, and model inventory recomputes integrity while rejecting path
traversal. Artifacts live under administrator-controlled `MODEL_DIR`; model artifacts
and metadata are committed/versioned.

**Residual:** A host or backend-account compromise can replace models and metadata
together; there is no external model signing/attestation. Out-of-distribution evasion
and false positives remain inherent to the small synthetic training corpus.

### T18 — Graph or behavioral analysis evasion/poisoning

**Threat:** An attacker stays below graph lookback/chain thresholds, slowly poisons a
behavioral baseline with allowed calls, or exploits cold-start clients; or legitimate
workflows trigger disruptive false positives.

**Mitigations:** Graph rules are deterministic over a 15-minute lookback and bounded
history; `GRP-001` is a hard graph block and other findings carry evidence paths.
Behavior baselines train only on live allowed completed events with a minimum of 20
samples and 30-day window; drift is tracked; `BEH-001` never blocks autonomously; cold
start emits no score. Graph/behavior exceptions are isolated and cannot override explicit
policy/authorization denies.

**Residual:** Patient low-and-slow chains can evade temporal rules; baseline poisoning
through allowed calls is possible; cold-start clients have no behavioral coverage;
heuristics can generate false positives or approvals that need analyst review.

### T19 — Benchmark overfitting or research misrepresentation

**Threat:** Detectors are tuned to the benchmark, failures are hidden, or descriptive
synthetic results are presented as production guarantees.

**Mitigations:** Dataset and semantic artifacts are frozen/versioned with SHA-256
checks; zero exact normalized text overlap with the semantic training corpus; all five
baselines and failed target checks are reported; test-split error cases (`MCPB-068`,
`MCPB-014`) are documented; logical results pinned in tests; documentation states
limitations and same-author synthetic provenance.

**Residual:** The dataset is authored by the same team as the detectors, small,
English-centric and not an independent holdout; test results were inspected after the
first run with no dataset/threshold changes; behavioral baselines fit per scenario.

### T20 — Incident replay side effects or evidence exposure

**Threat:** Replaying an incident calls upstream tools, mutates gateway state, misses
malicious behavior due to sanitized arguments, or leaks sensitive evidence.

**Mitigations:** Replay is sanitized and in memory; it never calls upstream tools and
writes no request events, threats, alerts, approvals, policy versions or rate-limit
state. Replay requires at least one linked `request_event`; reports persist only as
`replay` evidence plus audit row. Evidence/snapshots are RBAC-controlled, sanitized
(except detached policy documents needed for replay) and audit-logged; resolving/closing
requires a resolution summary.

**Residual:** Replay only sees stored sanitized arguments and snapshots; it cannot
reproduce upstream side effects, network conditions or redacted content. Evidence
snapshots and replay reports can contain sanitized sensitive content and remain mutable
by database administrators.

### T21 — Sandbox escape/resource abuse or Neo4j compromise

**Threat:** A user submits hostile code that escapes the optional sandbox or exhausts
host resources; or Neo4j credentials/sync leak graph data or allow lateral movement.

**Mitigations:** Sandbox is disabled by default, administrator-only, fail-closed when
Docker/image is unavailable, uses a locally present image only, sends code on stdin (no
shell/argv interpolation), and applies no network, read-only root, dropped capabilities,
no-new-privileges, non-root user, memory/CPU/PID limits, tmpfs restrictions and a
host-enforced timeout with best-effort kill. Audit records omit code/output. Neo4j sync
is explicit, administrator-only and outbound from NetworkX source of truth with
credentials in env.

**Residual:** Live Docker and Neo4j execution were not verified in this environment. A
container/kernel/runtime exploit could still escape; the sandbox is not a hardened
multi-tenant boundary. Neo4j compromise could expose projected graph data or be used for
lateral movement if credentials are over-privileged; output is untrusted text.

## Security invariants

1. No tool call is forwarded before authentication, registry lookup, ACL checks, schema
   validation and policy evaluation complete.
2. A hard authorization failure, `GRP-001` hard block or `block` policy cannot be
   overridden by a low risk score.
3. An approval is single-use and bound to exact canonical arguments.
4. Approval-required responses and high-risk tool output are withheld, not returned with
   a warning.
5. Known secrets/PII are masked before persistence, export and broadcast.
6. Only enabled, baseline-approved tools on enabled/trusted servers appear in the
   gateway tool list.
7. The semantic classifier and behavioral findings never block autonomously; missing or
   tampered model artifacts fall back safely (rules / `cold_start`).
8. Synthetic Security Lab, Evaluation Lab and incident replay execution never creates
   live events/threats/alerts/WebSocket messages or calls upstream tools.
9. The Docker sandbox is disabled by default and fails closed without executing code.
10. Every state-changing administrative action is audited.

## Out of scope

- Protecting against a compromised backend host or database administrator.
- Guaranteeing the safety or correctness of arbitrary upstream MCP implementations.
- Autonomous model-based enforcement, calibrated risk/model probabilities, or
  guarantees about downstream agent behavior.
- Multi-tenant isolation inside one deployment, or hardened multi-tenant sandboxing.
- High-availability, distributed rate limiting or cross-replica real-time delivery.
- Compliance certification (SOC 2, ISO 27001, HIPAA, etc.).
- OS-level malware sandboxing of upstream MCP tools; the gateway proxies tool calls and
  the optional Docker runner only executes small on-demand snippets.

See [LIMITATIONS.md](LIMITATIONS.md) for the operational consequences of these
boundaries.
