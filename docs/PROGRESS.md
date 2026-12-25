# MCPGuard — Development Progress Tracker

This tracker records the state of each delivery phase against the MCPGuard master
specification. Status values: **Done**, **In progress**, **Partial**, **Blocked**
(external dependency unavailable), **Not started**.

Last updated: 2026-12-25

## Baseline inherited from prior work

The workspace already contained a working MCPGuard foundation before this delivery
cycle started (imported as git commit `091899a`):

- FastAPI management API + MCP Streamable HTTP gateway using the official MCP SDK.
- stdio upstream adapter with allowlisted Python entrypoints.
- Deny-overrides policy engine (8 policy types), RBAC, JWT sessions, MCP API keys.
- Lexical prompt-injection / secret / PII detectors, sanitizer, tool baselines.
- Exact-argument single-use approvals, audit logs, WebSocket event stream.
- SQLite local mode + PostgreSQL/Alembic schema, Next.js dashboard (10 pages).
- 28-case synthetic Security Lab corpus; 27 backend tests passing.

## Phase tracker

| Phase | Scope in this delivery | Status | Acceptance criteria |
| --- | --- | --- | --- |
| 1 — Foundation | Git repo, dependency lock, `/api/v1` canonical API, CI workflow, tracker, threat model refresh | In progress | App starts, health responds, baseline tests pass |
| 2 — MCP Gateway | Existing gateway retained; add gateway-side graph/behavior hooks and protocol negative tests | Partial (inherited) | Real MCP client invokes permitted tool through gateway |
| 3 — Security Engine | Hybrid semantic classifier, aligned 6-factor risk model, DLP retained, integrity retained, approvals retained | In progress | Authorized calls succeed, unauthorized blocked, evidence recorded |
| 4 — Graph Intelligence | NetworkX graph engine over recorded interactions, graph threat checks, optional Neo4j sync, React Flow page | Not started | Controlled cross-server violation yields traceable graph evidence |
| 5 — Behavioral Intelligence | Isolation Forest baseline, feature extraction, model versions, cold start, drift, dashboard | Not started | Reproducible anomaly scores on held-out scenarios |
| 6 — Enterprise Dashboard | Landing page, new pages (graph, behavior, approvals, evaluation, incidents, reports), navigation, states | Not started | Dashboard shows only backend data |
| 7 — Evaluation Lab | MCPBench-Security dataset (60+ scenarios, splits), 5 baselines, metrics, exports, UI | Not started | Experiments reproducible via documented commands |
| 8 — Incident Management | Incidents, evidence, timeline, notes, sanitized policy replay, UI | Not started | Synthetic incident investigated and safely replayed |
| 9 — Testing & Hardening | Backend tests for new modules, frontend tests, lint, security scans, coverage | Not started | Critical workflows pass automated tests; limits documented |
| 10 — Deployment & Research | Docker/Compose updates, research report, dataset/model cards, ADRs, portfolio deliverables | Not started | Deployment verified or blockers documented |

## Known environment constraints

- **Docker is not installed** in this environment. Container builds, Compose, Neo4j
  and the Docker sandbox cannot be executed here; they are documented as
  unverified deployment gates.
- **PostgreSQL / Neo4j servers are not available locally.** PostgreSQL migrations
  and Neo4j sync are implemented and unit-tested with fakes/optional imports; they
  are not integration-tested against live servers.
- **No remote GitHub repository or hosting credentials** are configured. Nothing
  is pushed or deployed publicly.
- Python runtime is 3.10.5 (the spec suggests 3.12; all code is compatible with
  both, and Docker images use 3.12).

## Phase log

### Phase 1 — Foundation (in progress)

- Initialized git repository and imported the inherited baseline.
- Installed ML dependencies (numpy 2.2.6, scikit-learn 1.7.2, joblib 1.5.1, pandas 2.3.3).
- Canonical REST prefix moved to `/api/v1` with a hidden `/api` compatibility alias.
