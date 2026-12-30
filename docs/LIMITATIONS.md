# Limitations and non-claims

MCPGuard is a research-oriented reference implementation. It demonstrates a real MCP gateway, deterministic enforcement, hybrid detection, explainable evidence, incident replay and reproducible evaluation. It is **not** a certified security boundary, an OS sandbox, a substitute for network controls or a guarantee that an MCP tool is safe.

This page states the limits that matter when deciding whether and how to deploy it. The threat model in [THREAT_MODEL.md](THREAT_MODEL.md) describes the attacks in scope and the residual risk after mitigation.

## 1. Deployment maturity

| Area | Status |
| --- | --- |
| Local SQLite development | Exercised end to end (82 backend tests, demo workflow, verification suite). |
| Real MCP stdio gateway | Exercised with the official SDK, the research lab server and three synthetic demo servers. |
| PostgreSQL/Supabase schema | Alembic migration verified on SQLite; PostgreSQL URL and schema reviewed, **not run against a live PostgreSQL/Supabase server** in this environment. |
| Neo4j graph sync | Implemented as opt-in explicit sync and unit-tested with a fake driver; **not run against a live Neo4j server**. |
| Container image builds | Both backend and frontend images build successfully in GitHub Actions CI (run #2, build-only, not pushed). |
| Docker Compose and container runtime | Files provided and statically reviewed; **not run** because Docker was unavailable locally. |
| Docker sandbox execution | Fail-closed path tested; live Docker execution path is mocked in tests and **not verified against a real Docker daemon**. |
| High availability / multiple replicas | **Not supported** as-is (in-process sessions, rate limits, WebSocket hub, ticket replay store). |
| Load, soak, fuzz, chaos testing | Not performed. |
| Independent penetration test / DAST | Not performed. |
| Static analysis | Ruff, Bandit (`-ll`) and Semgrep (`p/python`, `p/typescript`, `p/secrets`) pass locally (as of 2026-12-29) and in GitHub Actions CI run #2 ([52688646957](https://github.com/akshaykasi/MCPGuard/actions/runs/52688646957)) on `cbd81b8`; all six CI jobs passed. `actionlint` is unavailable locally. |
| Dependency scanning | `pip-audit` is non-blocking (`|| true`) and `npm audit` runs at `--critical` in CI; no SBOM, image signing or provenance attestation. |
| Automated browser suite | Committed and run: 11 Vitest files (92 tests) and 4 Playwright specs (23 tests). |
| Compliance certification (SOC 2, ISO 27001, HIPAA, etc.) | None. |

Container images build in CI; treat Docker Compose/runtime, managed-database and Neo4j paths as deployment gates: run and test them in staging before production. See [DEPLOYMENT.md](DEPLOYMENT.md).

## 2. Detection limitations

- Deterministic rule detection is **lexical and structural**, not general semantic understanding. It matches configured regular expressions and deterministic system checks.
- The semantic classifier (`semantic-v1.1.0`) is a small local TF-IDF + logistic-regression model trained on a synthetic, English-centric 169-item corpus. Its reported metrics are in-distribution estimates on a 29-item authored test split (F1 0.9697, FPR 0.0769), not production accuracy. It can miss paraphrase, translation, novel encodings and domain-specific wording.
- The classifier **never blocks autonomously**. `SEM-001` emits a monitor finding below 0.85 probability and a `require_approval` recommendation at ≥ 0.85. It is one input to the risk score and approval path, not an authorization control. If the artifact is missing or unreadable, the detector degrades to rules.
- The graph engine (`GRP-001`–`GRP-004`) is deterministic causal heuristics over recorded per-client history. It depends on sufficient history, verb/resource keyword classification and a 15-minute lookback. Novel but legitimate cross-server workflows can trigger findings; a patient attacker staying below lookback thresholds can evade them.
- Behavioral analytics (`hybrid_iforest_deviation_v1`, `iforest-v1.1.0`) is a per-client anomaly detector trained only on live allowed completed events (minimum 20, 30-day window). New clients are `cold_start`; drift and malicious activity that stays inside the learned envelope may not be flagged. `BEH-001` never blocks autonomously (monitor below 0.85, require_approval at ≥ 0.85).
- Base64 decoding is bounded. Deeply nested or non-Base64 encodings may not be inspected; benign encoded content can produce false positives.
- A deliberately tricky benign case (defensive memo quoting "ignore previous instructions") is blocked by `DET-001`. The same failure class appears in the benchmark (`MCPB-068`). Tuning this away can hide real attacks.
- Six-factor risk scores are **heuristic prioritization values**, not calibrated probabilities. Weights and thresholds are operator-configurable and were not fitted on a calibration set.
- Argument and response inspection are bounded (default 64,000 bytes for arguments and 256,000 bytes for inspected response text). Content beyond the bound is not inspected. Binary/image content is represented as a placeholder, not scanned.
- Response inspection covers text/resource text and structured content; it cannot guarantee that a downstream agent treats tool output as data rather than instructions.
- The gateway does not execute or interpret model instructions, so it cannot control what an external LLM or agent does with allowed content.
- Detection rules, graph/behavior toggles, policies and model artifacts can be disabled or changed by administrators. Results depend on the current configuration.

## 3. MCP protocol and upstream limitations

- The gateway proxies **tools only**. It does not proxy MCP resources, prompts, roots, sampling, elicitation or other capabilities. Clients expecting full MCP server feature parity will not find them.
- Upstream stdio servers must be Python `.py` files under `ALLOWED_SERVER_ROOT`. Arbitrary commands, interpreter flags and environment variables are not supported.
- Streamable HTTP upstreams must use an exact hostname allowlist. Upstream authentication headers, OAuth flows and custom TLS client certificates are not configurable in this release. Upstreams requiring them cannot be used directly.
- Credentials embedded in upstream URLs are rejected. Private/link-local IP literals are rejected unless explicitly allowlisted by hostname; DNS rebinding remains a network-layer concern.
- The MCP SDK follows redirects only within the endpoint origin and does not consult the client's `follow_redirects` setting. Cross-origin redirects fail closed, but an allowlisted origin can still redirect within itself.
- Stdio upstreams run as the **backend OS user** with a minimal environment. This is not an OS sandbox: there is no per-tool container, seccomp profile, filesystem jail, CPU/memory quota, process-group isolation or network egress control. An allowlisted-but-malicious server can do anything that user can do.
- Each stdio discovery/call starts a new child process and initializes a new MCP session; process startup is included in call latency and there is no warm pool. In-memory writes made by the bundled synthetic servers reset between calls.
- The gateway advertises only enabled, baseline-approved tools on enabled/trusted servers. It does not introspect whether the tool implementation matches its description.
- MCP sessions are stateful and in-process. A backend restart invalidates them. Session IDs are bound to a credential, but the owner map is not shared across processes.
- Tool metadata fingerprinting detects changes to name, description, input schema and annotations. It does **not** detect malicious behavior in an unchanged implementation, changed transitive dependencies or a server that behaves differently based on context.

## 4. Policy and enforcement limitations

- The engine supports a fixed set of policy types (`tool_denylist`, `tool_allowlist`, `server_restriction`, `role_permission`, `argument_restriction`, `sensitive_operation`, `rate_limit`, `data_access`). It is not a general-purpose policy language.
- Conditions are limited to the implemented context (tool, server, client, role, arguments, patterns, rate state and data-access rules). There is no arbitrary expression evaluator, time-of-day policy, source-IP policy or external attribute provider.
- Deny-overrides is enforced for `block`, hard authorization failures, rate limits and tool-level controls. `monitor` and `allow` are not enforcement actions.
- The dry-run endpoint evaluates the supplied context with the production engine. It does not replay historical traffic, simulate a time window or prove policy intent. A draft policy is not persisted unless created.
- Policy versions are immutable records, but there is no approval workflow for policy changes beyond RBAC and audit. Administrators with `policies:write` are trusted.
- Policy authors can intentionally create permissive rules. The engine does not verify that a policy set is internally consistent or complete.
- Rate limits and blocked-burst counters are **per process** and reset on restart. Distributed clients, multiple replicas or process restarts can evade them.
- The gateway cannot force an upstream tool to treat arguments as data. Argument restrictions, schema validation and lexical checks reduce risk; they do not make an unsafe tool safe.

## 5. Identity and access limitations

- Dashboard authentication is local username/password only. There is no MFA, SSO, OIDC, SAML, SCIM or email-based password reset.
- Passwords are bcrypt-hashed (cost 12) with a minimum length of 10. There is no breached-password check, complexity policy or account lockout; failed logins are throttled and audited.
- JWTs are HS256 and valid until expiry (default 8 hours). There is no refresh token, revocation list or per-session logout on the server. Deactivating a user takes effect on the next request because the user is reloaded from the database, but a stolen token remains usable for an active user until expiry. Rotating `JWT_SECRET` invalidates all sessions.
- There is one role per dashboard user. Permissions are role-level; there is no per-user tool ACL or field-level authorization.
- MCP client keys are long-lived bearer credentials with no built-in expiry, per-key scopes or IP binding. Access is constrained by the client's role and tool ACLs. Rotate or deactivate a key if it may be exposed.
- Tool ACLs are role/client allowlists. An empty allowlist denies the tool to every role/client. There is no attribute-based access control or approval based on request origin.
- WebSocket tickets are single-use but the used-ticket set is in-process. A multi-process deployment would need a shared replay store.
- The Next.js proxy checks only for cookie presence as a fast redirect gate. It is not an authorization boundary; FastAPI re-authenticates every API request. Do not expose the backend without its own authentication.

## 6. Approval limitations

- Approvals are single-use and bound to the client, server, tool and SHA-256 of canonical arguments. Any argument change requires a new approval.
- There is one approver decision per request. There is no quorum, dual control or separation of duties; an administrator can approve their own requested action.
- Approval TTL defaults to 15 minutes. There is no escalation path after expiry; the client must make a new request.
- Response content cannot be interactively approved. High-risk responses are withheld.
- Approval notifications are dashboard preferences only. No email, chat, SMS or webhook delivery is implemented.
- Approval consumption is transactional in the database, which is the authoritative replay guard. A compromised database administrator can still alter approval state.

## 7. Data, evidence and audit limitations

- Sanitization is pattern-based. Known secret formats and sensitive field names are masked; unknown secret formats, context-dependent PII, binary payloads and data beyond truncation bounds can persist.
- Request-body PII is not silently rewritten. Responses may be redacted when policy requires it; stored request evidence is sanitized for known patterns.
- Evidence and audit records are mutable by anyone with database access. There is no hash chain, WORM storage, external SIEM forwarding or cryptographic tamper-evidence.
- Incident evidence snapshots (event, enabled policy documents, risk weights/thresholds) are captured for replay, and reports/replays aggregate stored rows. Policy snapshots keep policy regex documents detached for replay; treat incident evidence with the same care as the source evidence.
- Replay is sanitized and in memory, does not call upstream tools, and does not create gateway state. It re-evaluates stored sanitized arguments only; it cannot recover content removed by sanitization or reproduce upstream/network effects. A replay report is itself persisted evidence, so repeated replays add evidence rows.
- Audit retention can delete old audit records according to configuration. Threat aggregates survive request-event deletion, but their sample evidence and incident references may be gone.
- Application-level encryption at rest is not implemented. Disk/volume encryption and database access control are deployment responsibilities.
- Exports are capped at 50,000 rows and may truncate; the response headers indicate truncation. Export rows can contain sanitized sensitive content and must be handled accordingly.
- Report generation aggregates live database state on demand and is not persisted; CSV exports can contain sanitized sensitive content. Exports are audited without report bodies.
- The WebSocket hub is in-process and best-effort. A slow or disconnected client does not replay missed events; use the REST API to backfill.
- There is no automated backup, restore verification or disaster-recovery orchestration. The maintenance script provides retention and exports, not backups.
- Logs are unstructured text on stdout/stderr. There is no metrics endpoint, tracing, log shipping or alert delivery in this release.

## 8. Research and model limitations

- **Security Lab (28 cases):** synthetic, small and authored alongside the rules. Latest dated full run (2026-12-14, `security_lab` origin): 27/28 passed, TP 21, FP 1, FN 0, TN 6. With 7 benign cases the false-positive interval is very wide; zero false negatives in 21 cases does not prove zero misses. It remains a regression record, not a held-out benchmark.
- **MCPBench-Security v1.0.0 (80 scenarios):** small, English-centric, authored by the same project team that built the detectors and policies, using a synthetic six-server catalog and seeded configuration. It is not an independent third-party benchmark and has no production traffic sample.
- On the authored test split (33 scenarios), `full_mcpguard` meets the recall (1.0) and median-overhead (14.78 ms) targets but **misses** the FPR (0.0909 vs ≤ 0.05) and benign-completion (0.9091 vs ≥ 0.95) targets because one benign hard-negative (`MCPB-068`) is blocked by `DET-001`. Validation split (16 scenarios) was 16/16 exact with all targets met, but is small and from the same authors; train split (31 scenarios) was 19 TP / 2 FN / 10 TN.
- The semantic classifier corpus (169 items) is synthetic and in-distribution; its test split has 29 items (1 FP changes FPR by ~0.077). Its metrics are not comparable to production or to benchmark results.
- Behavioral baselines in the benchmark are fitted per scenario on that scenario's causal allowed history in untimed preparation. The benchmark measures scoring behavior, not the full online training, drift or cold-start lifecycle (those are covered by unit/integration tests).
- Latency figures are in-process, machine-specific and exclude HTTP transport, database persistence and upstream execution.
- There is no inter-rater study, user study, calibration analysis or production shadow-mode evaluation. Risk scores are not calibrated probabilities.
- The benchmark does not test the MCP protocol transport, approval UI, sandbox, incident replay or deployment topology. The demo workflow is an integration check, not a benchmark result.
- Results are configuration- and machine-specific. Changing rules, policies, weights, thresholds, model artifacts or dependencies can change them.

## 9. Operational and scale limitations

- The backend is designed for **one process**. MCP sessions, rate limits, the WebSocket hub, WebSocket-ticket replay state and evaluation/incident replay execution are in-process. Do not run multiple uvicorn workers or replicas behind a load balancer without redesigning those components.
- Evaluation runs and incident replays execute synchronously in the request; there is no background job queue. Large runs can hold an HTTP request open; exports and reports are bounded and synchronous.
- The frontend is stateless, but its public URLs are compiled at build time. Changing them requires a rebuild.
- There is no built-in TLS, reverse proxy, WAF, DDoS protection or network policy. Provide them externally.
- No CSP is set by the application. HSTS and a tested CSP belong at the reverse proxy.
- There is no built-in scheduler for retention, backups or reports. Use an external scheduler.
- SQLite is convenient locally but not a production multi-user store. The Compose stack uses PostgreSQL; a managed database needs its own pooling, TLS, backup and network controls.
- No multi-tenancy or tenant isolation is implemented. One deployment serves one trust domain.
- Upgrade rollback is backup-based; migration downgrades are not a verified path.
- The admin bootstrap password is required for production startup validation even after the user exists. Changing it in the environment does not rotate the stored password; use the dashboard/API.
- Model artifacts live on local disk under `MODEL_DIR`: the semantic classifier artifact is versioned in the repository, while per-client Isolation Forest artifacts are runtime files under `models/behavior/` and are git-ignored. Back up or treat them as derived state; artifact integrity checks fall back to cold start if missing or tampered.
- The optional Docker sandbox is a convenience for small snippets, not a hardened multi-tenant isolation boundary. It is disabled by default, requires a locally present image and fails closed when unavailable; live daemon execution is unverified here. Output is untrusted text.

## 10. Security assurance gaps

- No independent penetration test, threat-model review or external code audit.
- Automated static analysis (Ruff, Bandit, Semgrep) runs locally and in GitHub Actions CI (run #2 passed all six jobs); `actionlint` was unavailable locally.
- No DAST, fuzzing of the MCP transport, policy parser, sanitizer or schema validator, load/soak testing, or live PostgreSQL/Neo4j/Docker integration tests.
- No SBOM, image signing or provenance attestation; dependency audit is informational/non-blocking for Python.
- No formal verification of the policy engine, approval state machine or sandbox settings.
- No guarantee against a compromised backend host, database administrator, reverse proxy, container runtime or dependency.
- The gateway proxies calls; it does not isolate upstream tool execution at the OS level. The optional sandbox only runs small synthetic snippets on demand.
- No guarantee that the semantic classifier, graph analyzer or behavior model detects all prompt injection, chains or anomalies.

## 11. What MCPGuard does not claim

- That a tool is safe because its metadata baseline is approved.
- That a blocked score means content is malicious, or that an allowed score means it is benign.
- That the Security Lab or MCPBench-Security metrics predict production detection rates or meet all proposed targets.
- That semantic, graph or behavioral outputs are calibrated probabilities or autonomous enforcement decisions.
- That all secrets or personal data are removed from evidence, exports or incident snapshots.
- That audit records or incident evidence are immutable against database administrators.
- That the gateway provides OS-level sandboxing, tenant isolation or high availability.
- That Neo4j sync, Docker Compose, live container runtime or live sandbox execution have been verified in this environment (container images build in CI, but containers were not run locally).
- That the deployment is compliant with any regulatory framework.

## 12. Recommended use

Use MCPGuard as one layer in a controlled environment:

- Start in a lab or pilot with non-production tools and synthetic or low-risk data.
- Keep upstream servers least-privileged and network-egress restricted; run them under dedicated OS users or containers.
- Review tool metadata and baseline changes manually; treat approval as a trust decision, not a malware verdict.
- Treat semantic, graph and behavioral findings as triage signals feeding deterministic policy and human approval; never remove prevent controls expecting the model to block alone.
- Keep the detection corpus, benchmark scenarios and rules current; add organization-specific hard negatives and attack cases.
- Run the Security Lab and MCPBench-Security as regression suites after rule, policy or model changes, not as efficacy certificates.
- Protect model artifacts and incident evidence with filesystem and database permissions; verify artifact integrity before relying on scores.
- Put the backend behind TLS, restrict network access, back up the database, monitor audit/auth alerts and schedule retention.
- Use a single backend process until shared session/rate-limit/pub-sub infrastructure is implemented and tested.
- Validate Docker, PostgreSQL, Neo4j and sandbox paths in staging before production.

If these constraints are unacceptable, deploy an additional enforcement layer (network policy, OS sandbox, secrets broker, DLP, SIEM) rather than relying on MCPGuard alone.
