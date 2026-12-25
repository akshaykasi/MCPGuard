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
| 1 — Foundation | Git repo, dependency lock, `/api/v1` canonical API, CI workflow, tracker, threat model refresh | Done | Commit `a3831a1`; app starts, health responds, baseline tests pass |
| 2 — MCP Gateway | Existing gateway retained; gateway-side graph/behavior hooks integrated; protocol negative tests pending | In progress | Real MCP client invokes permitted tool through gateway |
| 3 — Security Engine | Hybrid semantic classifier, aligned 6-factor risk model, DLP retained, integrity retained, approvals retained | Done (backend) | Authorized calls succeed, unauthorized blocked, evidence recorded |
| 4 — Graph Intelligence | NetworkX graph engine, GRP-001..004, graph API, optional explicit Neo4j sync, React Flow page | In progress (backend done) | Controlled cross-server violation yields traceable graph evidence |
| 5 — Behavioral Intelligence | Hybrid Isolation Forest + deviation evidence baseline, features, model versions, cold start, drift, API, dashboard | In progress (backend done) | Reproducible anomaly scores on held-out scenarios |
| 6 — Enterprise Dashboard | Landing page, new pages (graph, behavior, approvals, evaluation, incidents, reports), navigation, states | Not started | Dashboard shows only backend data |
| 7 — Evaluation Lab | MCPBench-Security dataset (50–100 scenarios, splits), 5 baselines, metrics, exports, UI | In progress | Experiments reproducible via documented commands |
| 8 — Incident Management | Incidents, evidence, timeline, notes, sanitized policy replay, UI | Not started | Synthetic incident investigated and safely replayed |
| 9 — Testing & Hardening | Backend tests for new modules, frontend tests, lint, security scans, coverage | In progress | Critical workflows pass automated tests; limits documented |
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
- Python runtime is 3.10.5 (all code is compatible with 3.12; Docker images use 3.12).

## Phase log

### Phase 1 — Foundation (commit `a3831a1`)

- Initialized git repository and imported the inherited baseline (`091899a`).
- Installed ML dependencies (numpy 2.2.6, scikit-learn 1.7.2, joblib 1.5.1, pandas 2.3.3).
- Canonical REST prefix moved to `/api/v1` with a hidden `/api` compatibility alias.
- Added CI workflow, `backend/pyproject.toml`, Alembic migration for new entities
  (verified on temporary SQLite), and `docs/PROGRESS.md`.
- Semantic classifier dataset (169 items, 113/27/29 train/val/test) and trained
  artifact `models/semantic_classifier_v1.joblib` (`semantic-v1.1.0`).

### Phase 3 — Security engine: semantic classifier + six-factor risk model (done backend)

- `backend/app/detectors/semantic.py`: lazy cached classifier, `SEM-001` finding
  (monitor below 0.85 probability, require_approval at ≥ 0.85; never blocks alone),
  missing artifact degrades to rules.
- `backend/app/security/risk.py`: six-factor risk model (prompt_injection 25%,
  behavioral 20%, graph 25%, tool sensitivity 10%, data sensitivity 10%, tool
  integrity 10%), extra category scores, explicit policy overrides.
- Gateway pipeline integrates semantic findings for requests and tool responses;
  Security Lab still evaluates 28 cases with the same outcome counts.
- Seed roles/settings/rule catalog updated for semantic, graph, behavior keys.

### Phase 4 — Graph threat intelligence (backend done)

- `backend/app/graph/analyzer.py`: causal rules over recorded interactions —
  GRP-001 critical cross-server sensitive read → outbound/destructive call;
  GRP-002 high novel rapid cross-server chain ending in a mutating call;
  GRP-003 low first-time tool after ≥ 5 calls; GRP-004 high first-time
  high-sensitivity resource class after ≥ 3 calls. Findings carry node/edge paths.
- `backend/app/graph/builder.py`: NetworkX `MultiDiGraph` projection and JSON export.
- `backend/app/graph/neo4j_sync.py`: explicit sync, fail-closed when unconfigured,
  fake-driver tested (no live Neo4j available).
- `backend/app/api/routers/graph.py`: `GET /graph`, `GET /graph/neo4j/status`,
  `GET /graph/nodes/{node_id}`, dry-run `POST /graph/analyze`, `POST /graph/sync`.
- `backend/tests/test_graph.py`: 12 tests passing.

### Phase 5 — Behavioral analytics (backend done; dashboard page pending)

- 12 causal features (`backend/app/behavior/features.py`); baseline training uses
  only live allowed completed events (up to 500 / 30 days, minimum 20 events).
- `IsolationForestBaseline` (`backend/app/behavior/model.py`), scoring schema
  `hybrid_iforest_deviation_v1`, model version prefix `iforest-v1.1.0`:
  1. 200-tree Isolation Forest fitted and scored on standardized features
     winsorized to the baseline's 5th–95th percentile envelope; raw decisions
     calibrated `0.35 + 0.3 * (median - d) / max(median - p05, 0.02)`.
  2. Directional robust deviation evidence: excursion beyond 2.5 baseline std
     (upward for most features, downward for `seconds_since_previous`), fixed
     evidence 2.0 for the first departure from a constant baseline feature,
     L2 norm mapped to `1 - exp(-(D/4)^2)`.
  3. `anomaly_score = max(calibrated_iforest, deviation_evidence)`.
  - Reason for schema bump: the pure forest was blind to zero-variance baseline
    features (e.g. always one server) and extrapolated monotonic session duration,
    ranking normal probes above cross-server bursts.
- `BehaviorEngine` (`backend/app/behavior/engine.py`): per-subject training,
  deterministic version `iforest-v1.1.0-<matrix sha8>`, SHA-256 artifact integrity
  (tamper/missing → safe `cold_start`), assessment persistence, drift detection,
  auto-training after the 20th eligible live event, `BEH-001` finding
  (medium/monitor; ≥ 0.85 high/require_approval; never blocks).
- Gateway pipeline/service integration: scores when enabled and `client_pk` set;
  exception-isolated; behavioral category feeds the six-factor risk score.
- `backend/app/api/routers/behavior.py`: overview, subjects, profiles, profile
  detail, assessments, `POST /train` (`behavior:write`, audited), dry-run
  `POST /score` (`behavior:read`, nothing persisted).
- `backend/tests/test_behavior.py`: 8 tests passing (causal features, constant
  feature detection, idle-gap non-flagging, drift, engine persistence/tamper,
  auto-train, API + RBAC).

### Verification snapshot

- `pytest backend/tests -q` → **47 passed** (includes graph 12, behavior 8, lab 1).
- `ruff check backend/app backend/tests scripts` → clean.
- No behavior artifacts left under `models/` after test teardown.

### Next

- MCPBench-Security dataset + benchmark harness + evaluation API/CLI.
- Incidents + sanitized replay, reports, models, sandbox (fail-closed) routers.
- Frontend landing + new dashboard pages, states, Vitest/Playwright tests.
- Docs (research report, dataset card, model cards, ADRs, threat model, API ref).
