# Limitations and non-claims

MCPGuard is a research-oriented reference implementation. It demonstrates a real
MCP gateway, deterministic enforcement, explainable evidence and a reproducible
lab. It is **not** a certified security boundary, a sandbox, a substitute for
network controls or a guarantee that an MCP tool is safe.

This page states the limits that matter when deciding whether and how to deploy
it. The threat model in [THREAT_MODEL.md](THREAT_MODEL.md) describes the attacks
that are in scope and the residual risk after mitigation.

## 1. Deployment maturity

| Area | Status |
| --- | --- |
| Local SQLite development | Exercised end to end. |
| Real MCP stdio gateway | Exercised with the official SDK and the bundled lab server. |
| PostgreSQL/Supabase schema | Alembic migration verified on SQLite; PostgreSQL URL and schema reviewed, **not run** in this environment. |
| Docker/Compose | Files provided and statically reviewed; **not built or run** because Docker was unavailable. |
| High availability / multiple replicas | **Not supported** as-is. |
| Load, soak, fuzz, chaos testing | Not performed. |
| Independent penetration test / SAST / DAST / dependency scan | Not performed. |
| Browser automation suite | Not committed; browser workflows were manually scripted through the agent harness. |
| Compliance certification (SOC 2, ISO 27001, HIPAA, etc.) | None. |

Treat the container and managed-database paths as deployment gates: build, run and
test them in staging before production. See [DEPLOYMENT.md](DEPLOYMENT.md).

## 2. Detection limitations

- Detection is **lexical and structural**, not semantic. It matches configured
  regular expressions and deterministic system checks.
- The corpus and rules are English-centric. Translation, paraphrase, indirect
  phrasing, long-context manipulation and novel encodings can evade detection.
- The optional `semantic_similarity_enabled` setting is off by default; no
  semantic/model classifier is implemented in this release.
- Base64 decoding is bounded. Deeply nested or non-Base64 encodings may not be
  inspected; benign encoded content can also produce false positives.
- The corpus contains a deliberate false positive: a defensive memo that quotes
  "ignore previous instructions". Lexical detectors cannot reliably distinguish a
  quotation from an instruction. Tuning this away can hide real attacks.
- Risk scores are **heuristic prioritisation values**, not calibrated
  probabilities. Weights and thresholds are operator-configurable and were not
  fitted on a calibration set.
- Argument and response inspection are bounded (default 64,000 bytes for
  arguments and 256,000 bytes for inspected response text). Content beyond the
  bound is not inspected. Binary/image content is represented as a placeholder,
  not scanned.
- Response inspection covers text/resource text and structured content; it cannot
  guarantee that a downstream agent treats tool output as data rather than
  instructions.
- The gateway does not execute or interpret model instructions, so it cannot
  control what an external LLM or agent does with allowed content.
- Detection rules can be disabled or edited by administrators. Results depend on
  the current configuration and are not comparable across configurations without
  recording that configuration.
- The 28-case corpus is a regression suite, not a representative sample of
  production traffic. See [RESEARCH.md](RESEARCH.md) for statistical caveats.

## 3. MCP protocol and upstream limitations

- The gateway proxies **tools only**. It does not proxy MCP resources, prompts,
  roots, sampling, elicitation or other capabilities. Clients expecting full MCP
  server feature parity will not find them.
- Upstream stdio servers must be Python `.py` files under `ALLOWED_SERVER_ROOT`.
  Arbitrary commands, interpreter flags and environment variables are not
  supported.
- Streamable HTTP upstreams must use an exact hostname allowlist. Upstream
  authentication headers, OAuth flows and custom TLS client certificates are not
  configurable in this release. Upstreams requiring them cannot be used directly.
- Credentials embedded in upstream URLs are rejected. Private/link-local IP
  literals are rejected unless explicitly allowlisted by hostname; DNS rebinding
  remains a network-layer concern.
- The MCP SDK follows redirects only within the endpoint origin and does not
  consult the client's `follow_redirects` setting. Cross-origin redirects fail
  closed, but an allowlisted origin can still redirect within itself.
- Stdio upstreams run as the **backend OS user** with a minimal environment.
  This is not an OS sandbox: there is no per-tool container, seccomp profile,
  filesystem jail, CPU/memory quota, process-group isolation or network egress
  control. An allowlisted-but-malicious server can do anything that user can do.
- Each stdio discovery/call starts a new child process and initializes a new MCP
  session; process startup is included in call latency and there is no warm pool.
- The gateway advertises only enabled, baseline-approved tools on enabled/trusted
  servers. It does not introspect whether the tool implementation matches its
  description.
- MCP sessions are stateful and in-process. A backend restart invalidates them.
  Session IDs are bound to a credential, but the owner map is not shared across
  processes.
- Tool metadata fingerprinting detects changes to name, description, input schema
  and annotations. It does **not** detect malicious behavior in an unchanged
  implementation, changed transitive dependencies or a server that behaves
  differently based on context.

## 4. Policy and enforcement limitations

- The engine supports a fixed set of policy types (`tool_denylist`,
  `tool_allowlist`, `server_restriction`, `role_permission`,
  `argument_restriction`, `sensitive_operation`, `rate_limit`, `data_access`).
  It is not a general-purpose policy language.
- Conditions are limited to the implemented context (tool, server, client, role,
  arguments, patterns, rate state and data-access rules). There is no arbitrary
  expression evaluator, time-of-day policy, source-IP policy or external attribute
  provider.
- Deny-overrides is enforced for `block`, hard authorization failures, rate limits
  and tool-level controls. `monitor` and `allow` are not enforcement actions.
- The dry-run endpoint evaluates the supplied context with the production engine.
  It does not replay historical traffic, simulate a time window or prove policy
  intent. A draft policy is not persisted unless created.
- Policy versions are immutable records, but there is no approval workflow for
  policy changes beyond RBAC and audit. Administrators with `policies:write` are
  trusted.
- Policy authors can intentionally create permissive rules. The engine does not
  verify that a policy set is internally consistent or complete.
- Rate limits and blocked-burst counters are **per process** and reset on restart.
  Distributed clients, multiple replicas or process restarts can evade them.
- The gateway cannot force an upstream tool to treat arguments as data. Argument
  restrictions, schema validation and lexical checks reduce risk; they do not
  make an unsafe tool safe.

## 5. Identity and access limitations

- Dashboard authentication is local username/password only. There is no MFA, SSO,
  OIDC, SAML, SCIM or email-based password reset.
- Passwords are bcrypt-hashed (cost 12) with a minimum length of 10. There is no
  breached-password check, complexity policy or account lockout; failed logins are
  throttled and audited.
- JWTs are HS256 and valid until expiry (default 8 hours). There is no refresh
  token, revocation list or per-session logout on the server. Deactivating a user
  takes effect on the next request because the user is reloaded from the database,
  but a stolen token remains usable for an active user until expiry. Rotating
  `JWT_SECRET` invalidates all sessions.
- There is one role per dashboard user. Permissions are role-level; there is no
  per-user tool ACL or field-level authorization.
- MCP client keys are long-lived bearer credentials with no built-in expiry,
  per-key scopes or IP binding. Access is constrained by the client's role and
  tool ACLs. Rotate or deactivate a key if it may be exposed.
- Tool ACLs are role/client allowlists. An empty allowlist denies the tool to every
  role/client. There is no attribute-based access control or approval based on
  request origin.
- WebSocket tickets are single-use but the used-ticket set is in-process. A
  multi-process deployment would need a shared replay store.
- The Next.js proxy checks only for cookie presence as a fast redirect gate. It is
  not an authorization boundary; FastAPI re-authenticates every API request. Do
  not expose the backend without its own authentication.

## 6. Approval limitations

- Approvals are single-use and bound to the client, server, tool and SHA-256 of
  canonical arguments. Any argument change requires a new approval.
- There is one approver decision per request. There is no quorum, dual control or
  separation of duties; an administrator can approve their own requested action.
- Approval TTL defaults to 15 minutes. There is no escalation path after expiry;
  the client must make a new request.
- Response content cannot be interactively approved. High-risk responses are
  withheld.
- Approval notifications are dashboard preferences only. No email, chat, SMS or
  webhook delivery is implemented.
- Approval consumption is transactional in the database, which is the
  authoritative replay guard. A compromised database administrator can still
  alter approval state.

## 7. Data, evidence and audit limitations

- Sanitization is pattern-based. Known secret formats and sensitive field names
  are masked; unknown secret formats, context-dependent PII, binary payloads and
  data beyond truncation bounds can persist.
- Request-body PII is not silently rewritten. Responses may be redacted when policy
  requires it; stored request evidence is sanitized for known patterns.
- Evidence and audit records are mutable by anyone with database access. There is
  no hash chain, WORM storage, external SIEM forwarding or cryptographic
  tamper-evidence.
- Audit retention can delete old audit records according to configuration.
  Threat aggregates survive request-event deletion, but their sample evidence may
  be gone.
- Application-level encryption at rest is not implemented. Disk/volume encryption
  and database access control are deployment responsibilities.
- Exports are capped at 50,000 rows and may truncate; the response headers indicate
  truncation. Export rows can contain sanitized sensitive content and must be
  handled accordingly.
- The WebSocket hub is in-process and best-effort. A slow or disconnected client
  does not replay missed events; use the REST API to backfill.
- There is no automated backup, restore verification or disaster-recovery
  orchestration. The maintenance script provides retention and exports, not
  backups.
- Logs are unstructured text on stdout/stderr. There is no metrics endpoint,
  tracing, log shipping or alert delivery in this release.

## 8. Research limitations

- The labelled corpus is **synthetic, small and authored alongside the rules**. It
  is not an independent held-out benchmark.
- Latest full run: 28 cases, 21 malicious / 7 benign, 27 passed, 1 false positive,
  0 false negatives. With 7 benign cases, the false-positive rate estimate has a
  very wide confidence interval; zero false negatives in 21 cases does not prove
  zero missed attacks.
- The aggregate Research Analytics view includes earlier and category-filtered
  runs. Use a specific full-corpus run for a controlled comparison.
- Lab latency excludes database, network, MCP transport and upstream execution.
  The lexical benchmark measures only enabled pattern rules in one process.
- There is no comparison baseline, ablation study, inter-rater study, user study,
  calibration analysis or production shadow-mode evaluation.
- Results are configuration- and machine-specific. Changing rules, policies,
  weights, thresholds or dependencies can change them.
- The lab never executes upstream tools, so it cannot measure tool-side effects,
  real data leakage or process behavior.

## 9. Operational and scale limitations

- The backend is designed for **one process**. MCP sessions, rate limits, the
  WebSocket hub and WebSocket-ticket replay state are in-memory. Do not run
  multiple uvicorn workers or replicas behind a load balancer without redesigning
  those components.
- The frontend is stateless, but its public URLs are compiled at build time.
  Changing them requires a rebuild.
- There is no built-in TLS, reverse proxy, WAF, DDoS protection or network policy.
  Provide them externally.
- No CSP is set by the application. HSTS and a tested CSP belong at the reverse
  proxy.
- There is no built-in scheduler for retention, backups or reports. Use an external
  scheduler.
- SQLite is convenient locally but not a production multi-user store. The Compose
  stack uses PostgreSQL; a managed database needs its own pooling, TLS, backup and
  network controls.
- No multi-tenancy or tenant isolation is implemented. One deployment serves one
  trust domain.
- Upgrade rollback is backup-based; migration downgrades are not a verified path.
- The admin bootstrap password is required for production startup validation even
  after the user exists. Changing it in the environment does not rotate the stored
  password; use the dashboard/API.

## 10. Security assurance gaps

- No independent penetration test, threat-model review or code audit.
- No SAST, DAST, dependency vulnerability scan, SBOM, image signing or provenance
  attestation in the repository.
- No fuzzing of the MCP transport, policy parser, sanitizer or schema validator.
- No load, soak or failure-injection testing of MCP sessions, approvals or
  PostgreSQL.
- No formal verification of the policy engine or approval state machine.
- No guarantee against a compromised backend host, database administrator,
  reverse proxy, container runtime or dependency.
- No malware sandboxing. The gateway proxies calls; it does not isolate upstream
  tool execution at the OS level.
- No DLP, LLM firewall, WAF or endpoint protection. MCPGuard is one control among
  several, not a complete security program.

## 11. What MCPGuard does not claim

- That a tool is safe because its metadata baseline is approved.
- That a blocked score means content is malicious, or that an allowed score means
  it is benign.
- That the lab metrics predict production detection rates.
- That all secrets or personal data are removed from evidence.
- That audit records are immutable against database administrators.
- That the gateway provides OS-level sandboxing, tenant isolation or high
  availability.
- That the deployment is compliant with any regulatory framework.
- That the Docker, PostgreSQL or Supabase paths have been production-tested in this
  environment.

## 12. Recommended use

Use MCPGuard as one layer in a controlled environment:

- Start in a lab or pilot with non-production tools and synthetic or low-risk data.
- Keep upstream servers least-privileged and network-egress restricted; run them
  under dedicated OS users or containers.
- Review tool metadata and baseline changes manually; treat approval as a trust
  decision, not a malware verdict.
- Keep the detection corpus and rules current; add organization-specific hard
  negatives and attack cases.
- Run the Security Lab as a regression test after rule or policy changes, not as an
  efficacy certificate.
- Put the backend behind TLS, restrict network access, back up the database,
  monitor audit/auth alerts and schedule retention.
- Use a single backend process until shared session/rate-limit/pub-sub
  infrastructure is implemented and tested.

If these constraints are unacceptable, deploy an additional enforcement layer
(network policy, OS sandbox, secrets broker, DLP, SIEM) rather than relying on
MCPGuard alone.
