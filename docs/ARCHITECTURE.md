# Architecture

MCPGuard is one FastAPI process hosting two external surfaces over a shared database:

1. a dashboard/management REST API under `/api/v1` (hidden legacy alias `/api`) with JWT sessions and RBAC, and
2. a standards-compatible MCP Streamable HTTP gateway authenticated with MCP API keys.

A separate Next.js application renders the public landing page and the console pages, proxies browser API calls to FastAPI, and owns only the browser-facing login cookie. Upstream MCP servers are reached with the official MCP Python SDK. Analytical engines (semantic classifier, NetworkX graph analyzer, behavioral Isolation Forest) run in-process; Neo4j sync and the Docker sandbox are optional, explicit and fail-closed.

```text
Browser ── HTTP ──▶ Next.js (App Router, server + client components)
   │                     │ /api/proxy/*, /api/auth/*  (Next's own auth/proxy routes)
   │                     ▼
   │                FastAPI /api/v1/* (legacy alias /api/*) ── SQLAlchemy async ──▶ SQLite / PostgreSQL
   │                     │
   └── WebSocket ────────┤ /ws/security-events (one-time ticket)
                         │
MCP client ── HTTP ────▶ /mcp/gateway (Streamable HTTP, mcp_ bearer key)
                         │
                         ├── auth → session binding
                         ├── registry → ACL/schema → rules + semantic
                         ├── policy (deny-overrides) + approval lookup
                         ├── graph sequence analysis (GRP-001..004)
                         ├── behavioral scoring (Isolation Forest + deviation)
                         ├── six-factor risk → approval lifecycle (single-use)
                         ├── upstream MCP client (stdio / allowlisted HTTP)
                         └── response inspection → redaction → persist → broadcast
```

## Repository layout

| Path | Responsibility |
| --- | --- |
| `backend/app/main.py` | FastAPI app factory, canonical `/api/v1` router + hidden `/api` alias, security headers, WebSocket, OpenAPI. |
| `backend/app/api/routers/` | Management API endpoints (auth, health, events, threats, graph, behavior, servers, tools, policies, approvals, incidents, lab, evaluations, reports, models, sandbox, research, users, clients, settings, audit, alerts, dashboard, detection rules). |
| `backend/app/gateway/` | MCP transport, auth middleware, session handling, tool-call orchestration/pipeline, upstream client. |
| `backend/app/detectors/` | Configurable pattern rules, system-check findings and the local semantic classifier (`semantic.py`). |
| `backend/app/graph/` | Causal graph analyzer (`GRP-001`–`GRP-004`), NetworkX projection builder and optional explicit Neo4j sync. |
| `backend/app/behavior/` | Causal feature extraction, hybrid Isolation Forest baseline model and persistence/engine. |
| `backend/app/benchmark/` | MCPBench-Security dataset loader, detached registry, five cumulative baselines, metrics and harness. |
| `backend/app/policies/` | Deny-overrides policy engine and validation. |
| `backend/app/security/` | JWT, API-key hashing, authorization, sanitization, six-factor risk scoring, canonicalization, shared models/types. |
| `backend/app/services/` | Registry/discovery, approvals, event recording, lab runner, evaluation service, incident service + replay, reports, model registry, fail-closed sandbox, seeding, settings, rate limiting, WebSocket hub, audit. |
| `backend/app/models/entities.py` | SQLAlchemy entity model (26 tables). |
| `backend/alembic/` | Production schema migrations. |
| `backend/tests/` | Pytest suite (12 files, 82 tests, 85% coverage). |
| `frontend/app/` | Next.js routes: public landing `/`, `/login`, console pages and `/api/proxy/*`, `/api/auth/*` route handlers. |
| `frontend/components/` | Landing, layout/navigation, dashboard views, dialogs and UI primitives. |
| `frontend/lib/` | Typed API client, auth context, WebSocket provider, types, hooks. |
| `frontend/__tests__/`, `frontend/e2e/` | Vitest unit tests (11 files / 92 tests) and Playwright specs (4 files / 23 tests). |
| `models/` | Committed `semantic_classifier_v1.joblib` + metadata; runtime `models/behavior/` artifacts (git-ignored). |
| `mcp_servers/` | Allowlisted local stdio MCP servers: research lab server and three synthetic demo servers (document, database, messaging). |
| `evaluation/` | MCPBench-Security dataset builder, committed dataset, semantic corpus builder, benchmark CLI and results artifacts. |
| `scripts/` | Environment generation, seed, maintenance, real MCP verification, demo workflow, semantic training. |
| `docs/` | Security, research, operations documentation, ADRs, ER diagram, reports and portfolio material. |
| `.github/workflows/ci.yml` | Backend, Semgrep, frontend, Playwright E2E, dependency hygiene and container build jobs. |

## Request lifecycle (tool call)

1. **Transport authentication.** Every HTTP request to `/mcp/gateway` must carry `Authorization: Bearer mcp_...`. The key format is checked, SHA-256 hashed and looked up among active clients. The actor's role is loaded from the database.
2. **Session binding.** If the request carries `Mcp-Session-Id`, the in-process owner map and the SDK's authenticated user context must agree with the current client. A session opened by one credential cannot be used by another.
3. **JSON-RPC handling.** The official SDK's `StreamableHTTPSessionManager` handles initialization, capability negotiation, SSE responses and session state. The gateway server advertises only approved tools from enabled/trusted servers.
4. **Registry mapping.** The qualified name `<server_slug>__<tool_name>` is resolved to a database tool, server and baseline.
5. **Lexical + semantic inspection.** Enabled detection rules scan flattened/canonicalized arguments with normalization, hidden Unicode checks and bounded Base64 decoding. When available, the local semantic classifier adds a `SEM-001` finding (`monitor` below 0.85 probability, `require_approval` at ≥ 0.85; never a block; unavailable artifact degrades to rules).
6. **Authorization.** Deterministic checks run in `security/authorization.py`: server registration/trust, tool enablement/baseline approval, role ACL, client ACL, argument size, metadata fingerprint mismatch, and a viewer/read-only posture check. Any hard failure yields an immutable deny regardless of score.
7. **Policy evaluation.** Enabled policies are evaluated in descending priority before forwarding. Matching `block` actions always override `allow` or `require_approval`. Tool-level approval and rate limits are additional hard controls. A previously approved, unconsumed approval bound to the exact argument fingerprint permits a `require_approval` call to proceed.
8. **Graph analysis.** Unless disabled, `graph/analyzer.py` examines the client's prior allowed calls (15-minute lookback, bounded history) and emits `GRP-001`–`GRP-004` findings with node/edge evidence paths. `GRP-001` is a critical hard graph block; other rules contribute severity-scored risk/approval.
9. **Behavioral scoring.** Unless disabled and when the client has a client record, the behavior engine scores the current request against the client's active Isolation Forest profile. Cold-start clients produce no score/finding. Anomalies emit `BEH-001` (medium/monitor below 0.85, high/require_approval at ≥ 0.85; never a block). Analytics exceptions are logged and never silently authorize or deadlock the gateway.
10. **Risk aggregation.** Six-factor risk scoring combines prompt-injection/suspicious-argument findings, behavioral score, graph findings, tool sensitivity, data sensitivity and tool integrity with explicit policy/authorization overrides. Scores are explainable prioritization values, not probabilities.
11. **Approval branch.** If approval is required and no matching valid approval exists, a pending request is created with a TTL, sanitized arguments and a SHA-256 argument fingerprint. The client receives a blocked result containing the approval ID. The event is persisted as `approval_required`; behavioral assessment bookkeeping is deferred until the post-event path.
12. **Pre-forward checks.** Approved calls validate against the registered JSON Schema. Any prior approval is consumed atomically before forwarding, so concurrent or replayed attempts cannot execute twice.
13. **Upstream call.** The real MCP client launches the allowlisted stdio process or connects to an allowlisted HTTP upstream, initializes a session and calls the original tool name (not the namespaced name). Calls are bounded by timeout and never silently retried.
14. **Response inspection.** Response content is scanned by response-scoped rules and the semantic classifier. Risk is recomputed. High-risk responses and responses that require approval are withheld (a response cannot be interactively approved). PII/secret findings can trigger deterministic redaction before content is returned and logged.
15. **Persistence and broadcast.** A sanitized request event is stored with decision, risk, findings, policy outcome, rule IDs, latency and data origin. Behavioral assessments are persisted and cold-start profiles auto-train when the 20th eligible live allowed completed call is recorded. The event is broadcast over the WebSocket hub after commit.

Failures are fail-closed: evaluation errors, schema errors, timeouts and upstream errors produce a blocked/error result and a persisted event where possible. Optional analytics failures are isolated and logged; they never bypass deterministic deny controls.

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
- A server cannot be marked trusted without a successful test and at least one approved tool; untrusting or disabling a server immediately removes its tools from the gateway listing.

## Analytical engines

### Semantic prompt-injection classifier

- Project-trained TF-IDF (word 1–2 + char 3–5 n-grams) + `LogisticRegression(liblinear, C=4.0, class_weight=balanced)`, `semantic-v1.1.0`, threshold 0.55.
- Artifact `models/semantic_classifier_v1.joblib` with `models/semantic_classifier_v1.meta.json`; lazy, process-wide cached loading with mtime keying.
- In-distribution 169-item synthetic corpus (113/27/29); test F1 0.9697, FPR 0.0769.
- Design constraint: never the sole authorization mechanism. High-confidence findings only recommend approval; missing/corrupt artifacts fall back to deterministic rules.

### Graph threat intelligence

- Pure `analyze_sequence` plus `graph/builder.py` NetworkX `MultiDiGraph` projection over persisted live events.
- Rules: `GRP-001` critical cross-server sensitive read → outbound/destructive call; `GRP-002` high novel rapid cross-server chain ending in mutation; `GRP-003` low first-time tool after ≥ 5 calls; `GRP-004` high first-time high-sensitivity resource class after ≥ 3 calls.
- API: `GET /api/v1/graph`, `GET /api/v1/graph/neo4j/status`, `GET /api/v1/graph/nodes/{node_id}`, dry-run `POST /api/v1/graph/analyze`, explicit `POST /api/v1/graph/sync`.
- Neo4j is optional and explicit (`NEO4J_URI`, default backend NetworkX); unit-tested with a fake driver, not live-verified.

### Behavioral analytics

- 12 causal features (`behavior/features.py`) computed from events at or before time `t` (requests in trailing windows, failed-ratio, distinct tools/servers/resources, cross-server transition rate, session duration, payload bytes, historical risk mean, tool-sequence novelty, seconds since previous, resource classes).
- `IsolationForestBaseline` (`behavior/model.py`): 200-tree forest on standardized features winsorized to the baseline's 5th–95th percentile envelope, calibrated so median maps to 0.35 and p05 to 0.65; combined via `max` with directional robust-deviation evidence (2.5σ margin, fixed novelty evidence 2.0 for departure from a constant feature, L2 norm mapped by `1 - exp(-(D/4)^2)`). Scoring schema `hybrid_iforest_deviation_v1`, version prefix `iforest-v1.1.0`.
- Profiles are per client (`mcp_client`), trained only on live allowed completed events (min 20, 30-day window, up to 500 events), auto-trained on the 20th eligible event, deterministic version `iforest-v1.1.0-<matrix sha8>`, artifact SHA-256 verified on load; tamper/missing → `cold_start`. Drift is tracked from recent anomaly statistics.
- API: overview, subjects, profiles, profile detail, assessments, audited `POST /api/v1/behavior/train`, dry-run `POST /api/v1/behavior/score` (not persisted).
- Never blocks autonomously.

### Evaluation harness (MCPBench-Security)

- `benchmark/dataset.py` validates dataset structure/counts/hashes and selects splits; `registry.py` builds detached in-memory servers/tools/rules/policies; `baselines.py` runs five cumulative baselines through the production `compute_risk`; `metrics.py` computes confusion/metrics/type-7 percentiles/overhead/targets/per-category; `harness.py` handles warm-up, timed loop, no-op control and snapshots.
- CLI `evaluation/experiments/run_benchmark.py` writes JSON, summary CSV, case CSV and Markdown. Evaluation API lazily persists dataset/cases/runs/results with SHA verification (`data_origin="evaluation"`), RBAC and audited exports.
- No database, network or upstream execution is required for benchmark runs.

### Incident investigation and replay

- `services/incidents.py` manages incidents, evidence, timeline and sanitized in-memory replay (`REPLAY_MODE="sanitized_in_memory_replay"`).
- Linking events captures sanitized event snapshots, enabled policy snapshots and risk/threshold config snapshots. Replay reconstructs findings with production rules, optional semantic classifier, current registry ACLs, snapshot/current policies, fresh isolated rate-limit state and snapshot weights/thresholds. No request event, threat, alert, approval, policy version or rate-limit state is written and no upstream is called; the report is stored as `replay` evidence with an audit row.
- Resolving/closing requires a non-blank `resolution_summary`.

### Reports, models, health and sandbox

- Reports aggregate recorded database state on demand (executive/incidents/evaluations; JSON/Markdown/CSV; exports audited without bodies).
- Model registry reads semantic metadata and behavior version/profile/artifact integrity; missing/tampered artifacts reported unavailable.
- Health includes additive best-effort component summaries (semantic classifier, behavior models, graph/Neo4j configured, sandbox status, evaluation dataset) without failing liveness or leaking stack traces.
- Sandbox runner is optional, disabled by default and fail-closed; see `docs/adr/0011`.

## Data model

Twenty-six tables are defined in `backend/app/models/entities.py`; the full Mermaid ER diagram is in [ER_DIAGRAM.md](ER_DIAGRAM.md).

| Group | Tables | Purpose |
| --- | --- | --- |
| Identity and access | `roles`, `users`, `clients` | Dashboard identities, RBAC roles and MCP client credentials (hashed keys, role, active state). |
| MCP inventory | `mcp_servers`, `mcp_tools`, `tool_baselines` | Upstream inventory, transport config, trust/health, ACLs, restrictions, risk controls and immutable baseline history. |
| Policy and detection | `security_policies`, `policy_versions`, `detection_rules` | Versioned deny-overrides policies and data-driven lexical/system detection rules. |
| Runtime evidence | `request_events`, `threat_events`, `security_alerts`, `approval_requests` | Sanitized live MCP call evidence, aggregated findings, operational alerts and exact-argument single-use approvals. |
| Audit and settings | `audit_logs`, `gateway_settings` | Administrative/security trail and runtime risk weights, thresholds, retention and gateway config. |
| Security Lab | `test_cases`, `test_results` | Labelled synthetic 28-case corpus and per-run outcomes (`security_lab`). |
| Behavior | `model_versions`, `behavioral_profiles`, `anomaly_assessments` | Model artifacts/versions, per-client baseline profiles/drift and per-event scores. |
| Evaluation | `evaluation_datasets`, `evaluation_cases`, `evaluation_runs`, `evaluation_results` | Persisted MCPBench-Security dataset/cases, baseline runs and per-scenario outcomes (`evaluation`). |
| Incidents | `incidents`, `incident_evidence` | Incident workflow, evidence snapshots, timeline entries and replay reports. |

SQLite and PostgreSQL are both supported through SQLAlchemy's async engine. Alembic owns production schema creation; development may use `AUTO_BOOTSTRAP=true`.

## Frontend architecture

- Next.js **App Router**, React 19, TypeScript, Tailwind CSS 4 and Radix-based local UI primitives. Framer Motion provides transitions; Lucide supplies icons; Recharts and React Flow back analytics and graph views.
- Routes: public landing `/`, `/login`, and console pages `/overview`, `/traffic`, `/graph`, `/behavior`, `/threats`, `/servers`, `/tools`, `/policies`, `/approvals`, `/incidents`, `/incidents/[id]`, `/audit`, `/lab`, `/evaluations`, `/research`, `/reports`, `/models`, `/settings`.
- Console routes are server `page.tsx` wrappers exporting `instant = false` around client `*-view.tsx` components. Client components fetch from the typed client in `lib/api.ts` through the Next proxy and render loading, empty, success and error states.
- The `mcpguard_access_token` JWT is stored in an **HttpOnly, SameSite=Lax cookie** by the Next.js login route. Browser JavaScript never reads the token.
- `proxy.ts` provides a fast cookie-presence redirect gate only. FastAPI performs all real authentication and authorization on every request.
- The dashboard is a client-data view; API data is never embedded or fabricated at build time. Time windows are sent to the server (`hours`) where possible.
- WebSocket authentication uses `POST /api/v1/auth/ws-ticket` (called through the Next proxy); the one-time ticket is consumed by `/ws/security-events` before the connection is accepted.
- Testing: Vitest unit tests for helpers/components/API client and Playwright E2E for public, graph, behavior and evaluation flows.

## Authentication and authorization

| Surface | Credential | Enforcement |
| --- | --- | --- |
| Dashboard API | JWT bearer or HttpOnly cookie | Signature, expiry, active user, RBAC permission per route. Canonical prefix `/api/v1`; legacy `/api` alias hidden from OpenAPI. |
| MCP gateway | `mcp_` API key | SHA-256 lookup, active client, role ACL, session binding. |
| WebSocket | One-time JWT ticket | Origin check, ticket expiry/consumption, active user. |
| Approvals | Dashboard user | `approvals:decide`; exact request ID; pending/expiry checks. |
| Evaluation / incidents / sandbox | Dashboard user | RBAC (`evaluations:*`, `incidents:*`, `sandbox:*`) and audit rows for writes/exports/executions. |

Roles are seeded as `administrator` (`*`), `security_analyst`, `developer` and `viewer`. Tool ACLs are independent: a dashboard role does not automatically grant access to an MCP tool.

## WebSocket

- Endpoint: `/ws/security-events?ticket=<one-time-ticket>`.
- Origin must be in `CORS_ORIGINS`.
- Server sends a `connected` message, then `security_event` messages for newly persisted live events. Only `ping` client messages are accepted.
- Security Lab and Evaluation Lab results are never broadcast.
- The hub is in-process; multiple backend replicas need a shared pub/sub layer.

## Security controls in depth

- **Deny overrides.** Hard authorization failures and policy blocks cannot be rescued by a low risk score. Scores prioritize attention; explicit controls decide. The semantic and behavior models never block alone.
- **Risk scoring.** Six explainable factors are weighted, normalized and recorded in the breakdown. Explicit overrides (authorization failure, rate limit, policy block) set floors. Scores are heuristic and are not calibrated probabilities.
- **Sanitization.** Secret/PII masking runs before persistence, export and WebSocket broadcast. It is independent of detector toggles so evidence storage cannot be weakened by disabling a rule.
- **Rate limiting.** A bounded in-process sliding window tracks per-client and per-tool requests, decisions and authentication failures. Limits are enforced before forwarding.
- **Approvals.** Bound to client, server, tool, exact canonical arguments and an expiry. Consumption is a single atomic conditional update. Approval decisions and notes are audited.
- **Upstream isolation.** Stdio children run as the backend's OS user with a minimal environment. `ALLOWED_SERVER_ROOT` confines entrypoints. HTTP URLs must be explicitly host-allowlisted; credentials in URLs and cross-origin redirects are rejected.
- **Synthetic isolation.** Security Lab uses in-memory registries; evaluation uses detached in-memory state; replay is sanitized and side-effect free. None calls upstream tools.
- **Sandbox fail-closed.** The optional Docker runner executes small snippets only when explicitly enabled and available; otherwise `503` with no execution/audit. It is not a hardened multi-tenant boundary.
- **Model artifact integrity.** Behavior artifacts are hash-verified; tamper/missing falls back to cold start. Semantic loader reports unavailable on failure.

## Architecture decision records

Design decisions are recorded in [adr/](adr/README.md): canonical API versioning, single-process scope, deny-overrides, approvals, hybrid non-autonomous detection, six-factor risk, graph source of truth, behavioral fail-safe, benchmark methodology, incident replay isolation, fail-closed sandbox, and frontend auth/proxy/data boundary.

## Extension points

- Add detection rules by inserting `DetectionRule` rows (or extending the seed) with scoped patterns, weights, severity and remediation; retrain/evaluate the semantic classifier separately.
- Add policy types in `policies/engine.py` and validate them in `validate_policy_document`; persist versions through the policy API.
- Add graph rules in `graph/analyzer.py` with evidence paths and tests.
- Extend behavioral features in `behavior/features.py` (bump the scoring schema/model version on breaking changes).
- Add upstream transports in `gateway/upstream.py` with explicit validation.
- Replace the in-memory rate limiter, session map and WebSocket hub with shared infrastructure for horizontal scaling; keep interfaces in `services/`/`gateway/`.
- Add benchmark scenarios only by bumping dataset version and updating pinned hashes/tests.
- Add dashboard metrics as new `/api/v1/dashboard/*` aggregates over persisted evidence.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the security analysis and [LIMITATIONS.md](LIMITATIONS.md) for deliberate scope limits.
