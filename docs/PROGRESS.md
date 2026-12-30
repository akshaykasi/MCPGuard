# MCPGuard — Development Progress Tracker

This tracker records the final state of each delivery phase against the MCPGuard
master specification, the verified evidence, and the environment blockers that
remain. Status values: **Done**, **In progress**, **Partial**, **Blocked**
(external dependency unavailable), **Not started**.

Last updated: 2026-12-30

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
| 1 — Foundation | Git repo, dependency lock, `/api/v1` canonical API, CI workflow, tracker, threat model refresh, semantic corpus/artifact | **Done** (`a3831a1`) | App starts, health responds, baseline tests pass |
| 2 — MCP Gateway | Existing real gateway retained; session/credential binding, RBAC, approvals, response inspection and graph/behavior hooks verified | **Done** | Real MCP client invokes permitted tool through gateway; 21/21 gateway checks and 31/31 demo checks pass live |
| 3 — Security Engine | Hybrid semantic classifier, aligned six-factor risk model, DLP, integrity and approvals retained; model inventory | **Done** | Authorized calls succeed, unauthorized blocked, evidence recorded |
| 4 — Graph Intelligence | NetworkX graph engine, `GRP-001`–`GRP-004`, graph API, optional explicit Neo4j sync, Threat Graph page | **Done** (live Neo4j **Blocked/unverified**) | Controlled cross-server violation yields traceable graph evidence |
| 5 — Behavioral Intelligence | Hybrid Isolation Forest + deviation evidence, 12 causal features, model versions, cold start, drift, API, Agent Behavior page | **Done** (unsupervised; no labelled attack corpus) | Reproducible anomaly scoring and fail-safe verified by tests, demo and benchmark ablation |
| 6 — Enterprise Dashboard | Public landing `/`, 17 console pages, auth/proxy boundary, navigation, loading/empty/success/error states, tests | **Done** | Dashboard shows only backend data; Vitest 92 + Playwright 23 + Next build pass |
| 7 — Evaluation Lab | MCPBench-Security dataset (80 scenarios, splits), five baselines, metrics, exports, Evaluation Lab page | **Done** | Experiments reproducible via documented commands; test-split target misses reported |
| 8 — Incident Management | Incidents, evidence, timeline, notes, sanitized in-memory replay, dashboard UI | **Done** | Synthetic incident investigated and safely replayed with no gateway side effects |
| 9 — Testing & Hardening | Backend tests, frontend tests, lint, security scans, coverage, CI workflows, demo workflow | **Done** (CI passing on GitHub) | Critical workflows pass automated tests; limits documented |
| 10 — Deployment & Research | Docker/Compose assets reviewed, setup/deployment docs, research report, dataset/model cards, ADRs, ER diagram, incident playbook, disclosure, portfolio | **Done** (docs); container images build in CI; live Compose/PostgreSQL/Neo4j/sandbox verification **Blocked** | Deployment verified or blockers documented |
| 11 - Local pre-release hardening | ESLint cleanup, secret checks, clean-clone verification, local CI workflow validation, static Docker asset fixes | **Done** (CI run #2 passed all 6 jobs; live Docker/Compose still unverified) | 0 ESLint warnings; clean clone passes backend/frontend gates; CI YAML validated locally |

## Known environment constraints

- **Docker is not installed locally.** Both backend and frontend container images
  build successfully in GitHub Actions CI (run #2, build-only, not pushed), but
  Compose startup/health checks and live execution of the optional Docker sandbox
  were not run locally; they are documented as unverified deployment gates.
  Compose assets and the disabled-by-default fail-closed sandbox are covered by
  static review and mocked tests only.
- **PostgreSQL / Supabase servers are not available locally.** Alembic
  migrations, seed idempotency and maintenance were verified on SQLite databases;
  the PostgreSQL URL and schema were reviewed but not integration-tested against a
  live PostgreSQL/Supabase server.
- **No live Neo4j server is available.** Graph sync is explicit-only and tested
  with a fake driver; live connectivity and Cypher compatibility are unverified.
- **Repository published.** <https://github.com/akshaykasi/MCPGuard> (`main`
  tracks `origin/main`). GitHub Actions run #2 on `cbd81b8` passed all six jobs;
  `main` CI is green. No hosting/deployment credentials were configured and
  nothing was deployed.
- **`actionlint` is not installed.** CI workflow validation was limited to PyYAML
  parsing, job/step structure checks, referenced path/script existence and local
  reproduction of the Ruff, Bandit and secret-check commands.
- **Semgrep is not installable in the backend virtualenv** because its pinned
  `mcp` dependency conflicts with `mcp==1.30.0`. Semgrep was run locally from an
  isolated tool environment (`E:\mcpguard-local\semgrep-venv`) and is a separate
  CI job rather than a backend requirement.
- **`npx` was unreliable on the host**; frontend checks were run with local
  package binaries (`node node_modules/...`). Playwright ran against installed
  Microsoft Edge (`PLAYWRIGHT_CHANNEL=msedge`); CI installs Chromium.
- **Local runtime versions:** Python 3.10.5 (Docker images use 3.12), Node.js
  24.21.0, npm 11.19.0. Python dependencies: numpy 2.2.6, scikit-learn 1.7.2,
  joblib 1.5.1, pandas 2.3.3, networkx 3.4.2, `mcp==1.30.0`.
- **Trusted model directory:** the semantic loader validates bundle structure and
  reports SHA-256 but does not pin a digest before joblib deserialization, so
  `MODEL_DIR` must be write-restricted. The behavioral loader verifies SHA-256
  before deserializing and degrades to `cold_start` on missing/tampered artifacts.
- **Runtime state:** local backend PIDs were left running on `127.0.0.1:8000`
  against SQLite. The live demo leaves registrations, request events, approvals,
  audit rows and a behavioral profile in the development database (temporary
  clients deactivated); generated `models/behavior/*.joblib` artifacts are
  git-ignored. These are runtime artifacts, not committed fixtures.

## Commit history

```text
091899a chore: import existing MCPGuard baseline (verified 27 backend tests)
a3831a1 feat(foundation): canonical /api/v1, CI, schema migrations and semantic classifier v1.1
12c3822 feat(security): semantic classifier, graph intelligence and behavioral analytics engines
da71de8 feat(evaluation): add MCPBench-Security dataset, five baselines, harness, API and artifacts
2f0669f feat(incidents): add investigation workspace, evidence snapshots and sanitized in-memory replay
4fc8c41 feat(reports-models-sandbox): add reports, model inventory, fail-closed sandbox and health components
0743c7d feat(frontend): add public landing and console pages for approvals, reports, models, incidents, graph, behavior and evaluations
66640d1 test(frontend): add Vitest unit suite and Playwright end-to-end coverage
d7d6831 ci: run frontend unit and Playwright suites and pass landing GitHub URL build arg
b428983 ci(quality): enforce 80% backend coverage and add Semgrep scan job
98f6111 feat(demo): add synthetic MCP servers and reproducible gateway demo workflow
bf711ed fix(benchmark): correct semantic corpus note and regenerate artifacts
f6b9265 docs: add ADRs, model cards, incident playbook, research report and portfolio kit
4fd4847 docs: refresh architecture, security, benchmark and verification documentation
17877f1 docs: finalize delivery progress tracker and documentation index
0548c8d Harden pre-release checks and frontend lint gate
7a50bc3 docs: record pre-release hardening verification
cbd81b8 Fix CI Playwright runner and frontend image public directory
```

Commits through `cbd81b8` were pushed to `origin/main` at
<https://github.com/akshaykasi/MCPGuard>; a follow-up documentation commit records
the published repository and CI run #2. Unrelated pre-existing root files
(`assets/`, `fonts/`, `index.html`, `main.js`, `styles.css`) were left untouched
and uncommitted.

## Phase log

### Phase 1 — Foundation (commit `a3831a1`)

- Initialized git repository and imported the inherited baseline (`091899a`).
- Installed ML dependencies (numpy 2.2.6, scikit-learn 1.7.2, joblib 1.5.1, pandas 2.3.3).
- Canonical REST prefix moved to `/api/v1` with a hidden `/api` compatibility alias.
- Added CI workflow, `backend/pyproject.toml`, Alembic migration for new entities
  (verified on temporary SQLite), and `docs/PROGRESS.md`.
- Semantic classifier dataset (169 items, 113/27/29 train/val/test) and trained
  artifact `models/semantic_classifier_v1.joblib` (`semantic-v1.1.0`, threshold
  0.55; SHA-256 `b229bb75…5cfd`; corpus SHA-256 `831941ca…8fd7d6`).

### Phase 2 — MCP Gateway

- Retained the real MCP Streamable HTTP gateway (`/mcp/gateway`) built on the
  official MCP Python SDK `mcp==1.30.0` with stateful JSON-RPC sessions, API-key
  auth, session-credential binding, default-deny tool ACLs, deny-overrides
  policies, exact-argument single-use approvals, JSON Schema validation, response
  inspection/withholding and secret/PII redaction.
- Integrated graph and behavior hooks into the live request pipeline; analytics
  exceptions are isolated and never authorize a call.
- Real gateway verification suite (`scripts/verify_gateway.py`): **21/21 checks**
  including real stdio invocation, RBAC denial before forwarding, approval
  create/decide/execute/consume/replay rejection, response injection withholding,
  PII redaction, viewer read-only blocking, session-credential binding and
  unauthenticated rejection.
- Demo workflow (`scripts/demo_workflow.py`) against three synthetic stdio servers
  (`document_server.py`, `database_server.py`, `messaging_server.py`) and the
  research lab server: **31 passed, 0 failed** live on 2026-12-29.

### Phase 3 — Security engine: semantic classifier + six-factor risk model (done backend)

- `backend/app/detectors/semantic.py`: lazy cached classifier, `SEM-001` finding
  (monitor below 0.85 probability, require_approval at ≥ 0.85; never blocks alone),
  missing/corrupt artifact degrades to rules.
- In-distribution classifier evaluation at threshold 0.55: test accuracy 0.9655,
  precision 0.9412, recall 1.0000, F1 0.9697, FPR 0.0769 (TP/FP/FN/TN = 16/1/0/12
  on the 29-item test split); train and validation 1.0000. These are small
  synthetic same-author results, not production accuracy.
- `backend/app/security/risk.py`: six-factor risk model (prompt_injection 25%,
  behavioral 20%, graph 25%, tool sensitivity 10%, data sensitivity 10%, tool
  integrity 10%), experimental bands 0–29 low, 30–59 medium, 60–79 high, 80–100
  critical, extra category scores and explicit policy/authorization overrides.
- Gateway pipeline integrates semantic findings for requests and tool responses;
  Security Lab still evaluates the 28 cases with the same outcome counts (27/28,
  one retained `DET-001` false positive on the defensive-quotation memo).
- Seed roles/settings/rule catalog updated for semantic, graph and behavior keys.
- Model inventory (`backend/app/api/routers/models.py`) exposes version,
  threshold, features, counts and artifact integrity checks.

### Phase 4 — Graph threat intelligence (backend + dashboard done; live Neo4j unverified)

- `backend/app/graph/analyzer.py`: causal rules over recorded interactions —
  `GRP-001` critical cross-server sensitive read → outbound/destructive call;
  `GRP-002` high novel rapid cross-server chain ending in a mutating call;
  `GRP-003` low first-time tool after ≥ 5 calls; `GRP-004` high first-time
  high-sensitivity resource class after ≥ 3 calls. Findings carry node/edge paths.
  Live analysis reads the prior 7 days / up to 300 live events with a 15-minute
  lookback.
- `backend/app/graph/builder.py`: NetworkX `MultiDiGraph` projection and JSON export.
- `backend/app/graph/neo4j_sync.py`: explicit sync, fail-closed when unconfigured,
  fake-driver tested (no live Neo4j available). `POST /api/v1/graph/sync` requires
  `policies:write`; NetworkX/database evidence remain authoritative.
- `backend/app/api/routers/graph.py`: `GET /graph`, `GET /graph/neo4j/status`,
  `GET /graph/nodes/{node_id}`, dry-run `POST /graph/analyze`, `POST /graph/sync`.
- `backend/tests/test_graph.py`: 12 tests passing; dashboard Threat Graph page
  added in Phase 6.

### Phase 5 — Behavioral analytics (backend + dashboard done)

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
  (tamper/missing → safe `cold_start`), assessment persistence, advisory drift
  detection, auto-training after the 20th eligible live event, `BEH-001` finding
  (medium/monitor; ≥ 0.85 high/require_approval; never blocks).
- Gateway pipeline/service integration: scores when enabled and `client_pk` set;
  exception-isolated; behavioral category feeds the six-factor risk score.
- `backend/app/api/routers/behavior.py`: overview, subjects, profiles, profile
  detail, assessments, `POST /train` (`behavior:write`, audited), dry-run
  `POST /score` (`behavior:read`, nothing persisted).
- `backend/tests/test_behavior.py`: 8 tests passing (causal features, constant
  feature detection, idle-gap non-flagging, drift, engine persistence/tamper,
  auto-train, API + RBAC). Dashboard Agent Behavior page added in Phase 6.

### Phase 6 — Enterprise dashboard, public landing and frontend tests

- Public landing page `/` (hero, feature overview, live health badge, demo/GitHub
  links) and `/login`; 17 console pages under `frontend/app/(dashboard)`:
  `overview`, `traffic`, `servers`, `tools`, `policies`, `approvals`, `threats`,
  `graph`, `behavior`, `incidents`, `audit`, `lab`, `evaluations`, `research`,
  `reports`, `models`, `settings`.
- All operational data comes from backend APIs through the Next.js proxy. Pages
  render loading, empty, success and error states and label synthetic origins
  (`security_lab`, `evaluation`) distinctly from `live`.
- Auth/proxy boundary: `POST /api/auth/login` forwards to FastAPI
  `/api/v1/auth/login`, sets an HttpOnly/SameSite=Lax cookie (Secure in
  production; max-age from `expires_in`) and returns only `{user, expires_in}`;
  `/api/proxy/[...path]` forwards to `${BACKEND_URL}/api/v1/...` with hop-by-hop
  headers stripped and `503` on backend failure; `proxy.ts` performs only a
  cookie-presence navigation redirect. WebSocket ticket comes from
  `POST /api/v1/auth/ws-ticket`.
- Added Vitest suite (11 files / 92 tests) and Playwright E2E specs
  (`public`, `graph`, `behavior`, `evaluations`; 23 tests) in commits `0743c7d`
  and `66640d1`; CI updated in `d7d6831`.

### Phase 7 — MCPBench-Security evaluation lab (dataset, CLI, API, artifacts, dashboard done)

- **Dataset v1.0.0** (`evaluation/datasets/mcpbench_security_v1.json`, builder
  `build_mcpbench_security.py`): 80 authored scenarios (53 malicious, 27 benign) across
  11 categories; stratified train/validation/test = 31/16/33 (test 22 malicious,
  11 benign); seed 42; MIT license; SHA-256
  `da484f22be81e5019c3f680833d0a842793fae2faa9cb4d998bf1d5709f5f3f9`. Validation
  enforces unique sequential IDs, RBAC roles, label/decision consistency, content
  and dataset hashes, and zero exact normalized text overlap with the 169-item
  semantic classifier corpus. Rebuilding reproduces the committed file byte-for-byte.
- **Benchmark package** (`backend/app/benchmark/`): `dataset.py` (loading,
  integrity, splits), `registry.py` (detached in-memory servers/tools/rules/policies;
  tool metadata shared with metadata-change scenarios), `baselines.py` (five
  cumulative baselines through production `compute_risk`), `metrics.py` (accuracy,
  precision, recall, F1, FPR, FNR, ASR, benign completion, exact-decision accuracy,
  type-7 percentiles, overhead vs no-op control, proposed targets, per-category
  breakdown), `harness.py` (warm-up, timed loop, control loop, environment/config
  snapshots, methodology text).
- **CLI** (`evaluation/experiments/run_benchmark.py`): `--split`, `--baselines`,
  `--output-dir`, `--tag`, `--no-warmup`; writes JSON, summary CSV, case CSV and
  Markdown.
- **Official artifacts** in `evaluation/results/` for test, validation and train.
  Test split (33 scenarios) measured: `full_mcpguard` accuracy 0.9697, precision
  0.9565, recall 1.0000, F1 0.9778, FPR 0.0909, ASR 0.0000, benign completion
  0.9091, exact decision accuracy 0.9394 (TP/FP/FN/TN = 22/1/0/10), median
  14.80 ms, P95 38.23 ms, overhead 14.78 ms. Proposed targets: recall and overhead
  met; **FPR and benign completion not met** because benign `MCPB-068` (defensive
  quotation) is blocked by `DET-001`. `MCPB-014` is a TP but fails exact-decision
  matching (block vs expected require_approval). Behavioral cases
  `MCPB-049`/`MCPB-051` are recovered only by `full_mcpguard`; graph adds `GRP-001`
  on `MCPB-041`/`042` and `GRP-004` on `MCPB-047`. Validation: `full_mcpguard`
  16/16 exact, all targets met (median 17.48 ms, P95 39.41 ms, overhead 17.46 ms).
  Train: 19/0/2/10, recall 0.9048 (median 14.50 ms, P95 29.63 ms, overhead
  14.48 ms). Results were not tuned on test; see `docs/BENCHMARK.md`.
- **Artifact regeneration (2026-12-29):** commit `bf711ed` corrected an inaccurate
  note in `backend/app/benchmark/harness.py` that claimed a “40-item held-out test
  set”; the semantic corpus is 169 items (113/27/29). All three official artifact
  sets (12 files) were regenerated with the corrected note (test
  `2026-12-29T12:50:30Z`, validation `12:50:36Z`, train `12:50:40Z`; Python
  3.10.5, numpy 2.2.6, scikit-learn 1.7.2, networkx 3.4.2). Logical counts and
  metrics were unchanged; latencies in the committed files are machine-specific.
- **Evaluation API** (`backend/app/services/evaluation_service.py`,
  `backend/app/api/routers/evaluations.py`): lazy idempotent dataset persistence with
  stored-SHA verification, `GET /evaluations/overview`, `GET /evaluations/datasets`,
  `GET /evaluations/dataset`, `POST /evaluations/runs` (201, audited
  `evaluation.run.create`), `GET /evaluations/runs`, `GET /evaluations/runs/{id}`,
  `GET /evaluations/runs/{id}/export?format=json|csv|markdown` (audited
  `evaluation.run.export`), RBAC (`evaluations:read`/`evaluations:write`), rows marked
  `data_origin="evaluation"`. Evaluation Lab page added in Phase 6.
- **Docs**: `docs/DATASET_CARD.md`, `docs/BENCHMARK.md`, `evaluation/README.md`.
- **Tests**: `backend/tests/test_benchmark.py` — 13 tests covering dataset
  integrity/determinism/tamper rejection/no corpus overlap, registry isolation and
  metadata agreement, metric math, pinned test-split reference results and known
  failure explanations, and the Evaluation API (RBAC, lazy persistence, run
  persistence, overview, detail, exports, audit, OpenAPI). Re-run after docs and
  artifact edits on 2026-12-29: **13 passed in 23.26s**.

### Phase 8 — Incident management and sanitized replay (backend + dashboard done)

- **Service** (`backend/app/services/incidents.py`): incident CRUD, evidence capture,
  synthesized timeline and sanitized in-memory replay.
  - Create links existing request events (deduplicated; unknown ids → 422), validates an
    active assignee, sets `risk_score` to the maximum linked event score, and captures a
    control snapshot per linked event: sanitized `event_snapshot`, enabled
    `policy_snapshot` (detached documents, not text-sanitized so policy regexes stay
    replayable), `config_snapshot` (`risk_weights`, `thresholds`,
    `semantic_threshold`), `captured_at` and `snapshot_meta` (`snapshot_policy_count`,
    `event_sha256`).
  - Evidence types `note|request_event|evidence|timeline|control` (`replay` is reserved
    for replay reports). `request_event` requires `ref_id` (404 if unknown) and captures
    a fresh snapshot; manual evidence requires a title and is sanitized; evidence `data`
    is capped at 64 KiB after sanitization. Server snapshot keys override caller keys.
  - Updates validate non-null fields, assignee and statuses (`open`, `investigating`,
    `contained`, `resolved`, `closed`); every status change appends `timeline` evidence;
    resolving/closing requires a non-blank `resolution_summary`, sets `closed_at` and
    reopening clears it; `{}` is a no-op. Title, description, resolution and evidence
    text/data are sanitized before persistence.
  - Timeline = `incident_created` + evidence ordered by `(created_at, priority, id)`;
    replay entries expose only summary/options.
- **Sanitized replay** (`REPLAY_MODE="sanitized_in_memory_replay"`): re-evaluates every
  linked `request_event`'s stored sanitized arguments in memory with production
  `PatternRuleDetector`, optional local semantic classifier (`SEM-001` never blocks
  alone), current registry ACL checks (`evaluate_tool_access`; removed server/tool fails
  closed with `DET-100`), reconstructed snapshot policies plus optional current policies
  (deduplicated by id), a fresh isolated `SlidingWindowCounter` seeded with one request,
  and `compute_risk` with snapshot weights/thresholds when available. Options:
  `use_snapshot_policies` (default true), `include_current_policies` (default false),
  `semantic_classifier_enabled` (default true). Missing snapshot and no live event →
  result `status: "skipped"`. Report persists as `replay` evidence plus `replay_count`,
  `last_replayed_at` and one audit row; no RequestEvent, ThreatEvent, SecurityAlert,
  ApprovalRequest, PolicyVersion or rate-limit state is created and no upstream is called.
- **API** (`backend/app/api/routers/incidents.py`, prefix `/incidents`, OpenAPI tag
  `Incidents`): `GET /incidents`, `GET /incidents/summary`, `POST /incidents` (201),
  `GET /incidents/{id}`, `PATCH /incidents/{id}`, `POST /incidents/{id}/evidence` (201),
  `GET /incidents/{id}/evidence`, `GET /incidents/{id}/timeline`,
  `POST /incidents/{id}/replay` (200). RBAC `incidents:read` / `incidents:write` /
  `incidents:replay`; audit actions `incident.create`, `incident.update`,
  `incident.evidence.add`, `incident.replay`. Documented in `docs/API.md`.
- **Tests** (`backend/tests/test_incidents.py`): 10 tests covering RBAC, CRUD, filters,
  pagination, sanitization, snapshot capture, validation/404/422 paths, duplicate event
  linking, status workflow/ownership/timeline/audit, replay requirement for linked
  events, missed-injection replay with no gateway side effects (row counts before/after,
  repeated replay), semantic toggle (`SEM-001` only → require_approval), snapshot vs
  current policy combinations, viewer-policy block, removed-registry fail-closed and
  missing-snapshot skip, summary and OpenAPI contract. Dashboard Incidents page added
  in Phase 6.

### Phase 8b — Reports, models, fail-closed sandbox and health components (done backend)

- **Reports** (`backend/app/services/reports.py`, `backend/app/api/routers/reports.py`,
  prefix `/reports`, OpenAPI tag `Reports`): `GET /reports` catalog and
  `GET /reports/{report_type}` for `executive`, `incidents` and `evaluations` with
  `format=json|markdown|csv`. Reports aggregate only recorded database state on demand
  (nothing persisted): executive traffic window (hours 1–720, default 24) with
  decision/risk/origin/category breakdowns, all-time incident/threat/alert/approval
  counts, control counts, behavior totals, dataset summary, latest persisted test-split
  `full_mcpguard` run and deterministic observations; incidents summary plus bounded
  newest-first register (`limit` 1–500, default 200) with evidence/replay counts;
  evaluations latest completed run per `(split, baseline)` with target checks and empty
  state. JSON returns the payload; Markdown/CSV return attachments with
  `Content-Disposition`, `Cache-Control: no-store`, `X-MCPGuard-Report-Type`,
  `X-MCPGuard-Report-Format`, optional `X-MCPGuard-Report-Rows`; CSV has a UTF-8 BOM
  and `lineterminator="\n"`. Executive CSV is rejected with `422`. Exports are audited
  as `report.export` (format, row/limit/hours, generation time — never report bodies).
- **Models** (`backend/app/services/model_registry.py`, `backend/app/api/routers/models.py`,
  prefix `/models`, tag `Models`): read-only `GET /models`, `/models/semantic`,
  `/models/behavior` (`version_limit` 1–200) and `/models/versions` (`model_type`,
  `limit` 1–200). Semantic info comes from the loaded detector metadata and
  `semantic_classifier_v1.meta.json` with `SEM-001` action policy, SHA-256 comparison
  and repository-relative artifact path; missing artifacts report `available: false`.
  Behavior info reports `hybrid_iforest_deviation_v1`, `iforest-v1.1.0`, thresholds,
  causal feature names, profile/drift counts and version rows with recomputed artifact
  integrity (path traversal outside `MODEL_DIR` treated as missing). Inventory includes
  latest test/full_mcpguard evaluation highlight and notes. RBAC `models:read` (all
  roles).
- **Fail-closed Docker sandbox** (`backend/app/services/sandbox.py`,
  `backend/app/api/routers/sandbox.py`, prefix `/sandbox`, tag `Sandbox`):
  `GET /sandbox/status?fresh=` (`sandbox:read`) with cached Docker probe (10 s TTL;
  `clear_docker_probe_cache()` for tests), CLI/daemon/image checks, limits, notes and
  explicit `reason`; `execution_available` requires `SANDBOX_ENABLED=true`, reachable
  daemon and an image already present locally (no automatic pulls). `POST
  /sandbox/execute` (`sandbox:execute`, administrators only via `*`; other roles 403)
  returns `503` with "No code was executed." and writes no audit when unavailable.
  Available path (mocked in tests; not verified against live Docker here) sends code on
  stdin to `docker run --rm --name ... --network none --memory ... --cpus ...
  --pids-limit ... --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m --cap-drop ALL
  --security-opt no-new-privileges --user 65534:65534 -i <image> python -I -`; timeout
  is clamped to `SANDBOX_TIMEOUT_SECONDS`, on expiry the CLI is killed and best-effort
  `docker kill` runs; output capped at 16,000 chars per stream; real attempts audit
  `sandbox.execute` with code SHA-256/bytes/timeout/exit/duration/image (never code or
  output). `SandboxRuntimeError` spawn failures return `503` and audit `outcome:
  "failure"`.
- **Health enrichment** (`backend/app/api/routers/health.py`): additive best-effort
  `components` with `semantic_classifier`, `behavior_models` counts, `graph`
  (`backend`, `neo4j_configured`), `sandbox` (`enabled`, `execution_available`,
  `fail_closed`, `reason`) and `evaluation` dataset summary; optional-component
  failures are reported inside `components` without failing liveness and stack traces
  are never leaked. Existing health fields unchanged.
- **Tests** (`backend/tests/test_reports_models_sandbox.py`): 12 tests covering
  report RBAC/anonymous 401/legacy alias/validation/executive CSV 422, executive
  before/after deltas with window exclusion, DB-matched controls/behavior/evaluation
  highlight, incident current-state transitions, Markdown/CSV exports, audit content
  (no bodies), CSV quoting/pipe escaping/BOM, truncation, evaluation latest-run map
  and export auditing, isolated in-memory empty states and renderer error paths,
  models inventory/semantic/behavior/versions with relative paths and DB-matched
  counts, artifact tamper/missing/path-traversal and unavailable-semantic unit cases,
  sandbox no-CLI probes, hardened Docker argv (code never in argv), fail-closed status,
  execute RBAC 403 for non-admins, 503 unavailable with no audit, mocked available
  execution with timeout clamping/default and audit redaction, runtime failure audit,
  health components and graceful degradation.
- **Docs**: `docs/API.md` updated with Health `components`, Reports, Models, Sandbox,
  audit actions and `422`/`503` error rows.

### Phase 9 — Testing, hardening, CI and demo workflow

- Commits `b428983` (backend coverage gate ≥ 80% + Semgrep job), `d7d6831`
  (frontend unit/Playwright CI and landing `GITHUB_URL` build arg) and `98f6111`
  (synthetic demo servers, `scripts/demo_workflow.py`, `docs/DEMO.md`).
- Backend verification: **82 tests passed**, **85% coverage**; Ruff, Bandit
  (`-ll`) clean; Semgrep (`p/python`, `p/typescript`, `p/secrets`) clean from the
  isolated tool environment; `scripts/verify_gateway.py` 21/21;
  `scripts/demo_workflow.py` 31/31 live.
- Frontend verification: TypeScript clean; ESLint 0 errors / 0 warnings (`--max-warnings=0`); Vitest
  11 files / 92 tests; Next.js production build passed (standalone output);
  Playwright 23 passed across 4 specs (`PLAYWRIGHT_CHANNEL=msedge`).
- Alembic migrations, seed idempotency and maintenance checks verified on SQLite.
- Historical Security Lab full run (2026-12-14, run
  `e7c74522ec8542ba90310469eba04253`): 27/28 passed, TP/FP/FN/TN =
  21/1/0/6; the single false positive is the deliberately tricky benign security
  memo quoting an injection phrase defensively (`DET-001`). Preserved, not
  relabeled or tuned away.
- CI workflow written (`.github/workflows/ci.yml`) for backend lint/tests/coverage,
  Bandit, Semgrep, frontend lint/typecheck/unit/build/E2E (locally validated in
  Phase 11); after publication, run #2 on `cbd81b8` executed all six jobs
  successfully (see Phase 12).

### Phase 10 — Documentation, research and governance close-out

- Existing docs refreshed (commit `4fd4847`): `README.md`, `docs/README.md`,
  `docs/SETUP.md`, `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/THREAT_MODEL.md`,
  `docs/SECURITY.md`, `docs/LIMITATIONS.md`, `docs/VERIFICATION.md`,
  `docs/RESEARCH.md`, `docs/BENCHMARK.md`, `docs/DATASET_CARD.md`,
  `docs/DEPLOYMENT.md`. Corrected canonical `/api/v1/health`,
  `/api/v1/audit-logs` and `/api/v1/auth/ws-ticket` references (legacy `/api`
  alias noted as hidden), added `MODEL_DIR`/`GRAPH_BACKEND`/`NEO4J_*`/`SANDBOX_*`
  environment variables, regenerated latencies and explicit non-claims.
- New docs (commit `f6b9265`):
  - 12 Architecture Decision Records + index (`docs/adr/0001`–`0012`).
  - `docs/ER_DIAGRAM.md` (Mermaid ER diagram, 26 tables).
  - `docs/MODEL_CARD.md` (semantic classifier and behavioral model cards).
  - `docs/INCIDENT_RESPONSE.md` (NIST SP 800-61r3-aligned playbook).
  - `docs/DISCLOSURE.md` (private coordinated disclosure policy; no invented
    email, bounty or SLA).
  - `docs/RESEARCH_REPORT.md` (exactly 18 numbered sections; 13 verified
    references with URLs/DOIs; measured results, error analysis, limitations,
    ethics and unverified infrastructure).
  - `docs/PORTFOLIO.md` (resume bullets, project descriptions, GitHub metadata,
    LinkedIn post, 2-minute interview explanation, 20 interview Q&A, 2-minute
    demo video script, 12-slide presentation outline).
- Benchmark harness corpus note corrected and official artifacts regenerated
  (commit `bf711ed`; see Phase 7).

### Phase 11 - Local pre-release hardening

- Commit `0548c8d` (later pushed to `origin/main`):
  - Frontend ESLint warnings reduced 20 -> 0 without relaxing rules: removed
    unused imports (`Incident`, `makeMetrics`) and typed 12 test fetch mocks as
    `vi.fn<typeof fetch>`; `npm run lint` now runs `eslint --max-warnings=0`.
  - CI workflow hardening (`.github/workflows/ci.yml`): Ruff checks
    `../mcp_servers`; the secret-hygiene grep rejects tracked `.env*` files
    (except `.env.example`), SQLite/DB variants and `models/behavior/` runtime
    artifacts.
  - Static container fixes: `backend/Dockerfile` copies `models/` and
    `evaluation/datasets/` for the semantic layer, Evaluation Lab and health
    summaries, and its health check probes `/api/v1/health`; `.dockerignore`
    excludes `frontend/.env*`, `models/behavior` and `evaluation/results`.
  - Docs: warning counts updated across README and docs; `docs/DEPLOYMENT.md`
    documents the in-container asset layout. This was a static review at the
    time because Docker is unavailable locally; both images later built
    successfully in GitHub Actions CI (run #2).
- Clean-clone verification of commit `0548c8d` (fresh local clone with no
  `.env`, `.venv`, `node_modules`, local database or runtime artifacts; 334
  tracked files):
  - Backend: 82 passed, 85.06% coverage; Ruff and Bandit (`-ll`) clean.
  - Frontend: `npm ci` (570 packages), `npm run lint` (`--max-warnings=0`),
    `tsc --noEmit`, Vitest 11 files / 92 tests, Next.js production build and
    Playwright 23/23 all passed (`PLAYWRIGHT_CHANNEL=msedge`).
  - Secret checks: tracked names match only `.env.example`; the CI secret grep
    finds no matches; content scan hits only intentional synthetic fixtures in
    `backend/app/services/seed.py`, `backend/tests/test_masking.py`,
    `evaluation/datasets/build_mcpbench_security.py` and the generated dataset
    JSON.
- Local CI workflow validation: `.github/workflows/ci.yml` parsed with PyYAML
  (6 jobs: backend, semgrep, frontend, e2e, dependency-scan, docker-build);
  referenced paths, npm scripts and Dockerfiles exist; local equivalents of
  Ruff, Bandit and the secret-check regex passed (including `.env.example`
  exclusion cases). `actionlint` is not installed locally. The workflow was
  later executed on GitHub; run #1 exposed two environment/clean-checkout
  issues and run #2 passed all six jobs (see Phase 12).

### Phase 12 - Publication and GitHub Actions CI (2026-12-30)

- Repository published at <https://github.com/akshaykasi/MCPGuard>. Commit
  `7a50bc3` recorded the hardening verification docs; CI run #1
  ([52545299880](https://github.com/akshaykasi/MCPGuard/actions/runs/52545299880))
  passed backend, Semgrep, frontend and dependency/secret-hygiene jobs, but
  failed the Playwright and frontend container-build jobs:
  - Playwright E2E failed during `npx playwright install --with-deps chromium`:
    `ubuntu-latest` moved to Ubuntu 26.04, while Playwright 1.55 supports only
    Ubuntu 20.04/22.04/24.04. Failure logs required GitHub sign-in; diagnosis
    used job/step metadata and the locked Playwright 1.55 platform data.
  - The frontend image build failed at `COPY --from=builder /app/public ./public`
    because the empty `frontend/public` directory is not tracked in a clean
    checkout.
- Commit `cbd81b8` pinned the `e2e` job to `ubuntu-24.04` (with an explanatory
  comment) and made the frontend builder run `mkdir -p public && npm run build`.
- CI run #2
  ([52688646957](https://github.com/akshaykasi/MCPGuard/actions/runs/52688646957))
  on `cbd81b8` passed all six jobs: Backend lint/security/tests, Semgrep,
  Frontend lint/typecheck/tests/build, Playwright E2E, Dependency/secret
  hygiene, and Container image builds (backend and frontend, not pushed).
- Still unverified: Docker Compose/runtime locally, live PostgreSQL/Supabase,
  live Neo4j sync, live Docker sandbox execution and any deployed/hosted
  environment. `actionlint` remains unavailable locally.

## Verification snapshot (2026-12-30)

| Check | Result |
| --- | --- |
| Backend pytest (`backend/tests`) | **82 passed** (~105–150 s); includes graph 12, behavior 8, benchmark 13, lab 1, incidents 10, reports/models/sandbox/health 12 |
| Backend coverage (`--cov=app`) | **85%**; CI/local gate ≥ 80% |
| Benchmark tests after final doc/artifact edits | **13 passed** in 23.26 s on 2026-12-29 |
| Ruff | Clean (`app tests ../scripts ../mcp_servers`) |
| Bandit | Clean (`-q -r app -x app/tests -ll`) |
| Semgrep | Clean (`p/python`, `p/typescript`, `p/secrets`) in isolated env; not a backend dependency |
| Real MCP gateway suite (`scripts/verify_gateway.py`) | **21/21 checks passed** |
| Demo workflow (`scripts/demo_workflow.py`) | **31 passed, 0 failed** (live, 2026-12-29) |
| Security Lab 28-case regression evidence | **27/28 passed** historical run preserved; one expected `DET-001` false positive |
| MCPBench-Security artifacts | Test, validation and train JSON/Markdown/summary CSV/cases CSV committed; logical counts pinned in tests; regenerated 2026-12-29 |
| Frontend TypeScript (`tsc --noEmit`) | Passed |
| Frontend ESLint | **0 errors, 0 warnings** (`--max-warnings=0`) |
| Frontend Vitest | **11 files / 92 tests passed** |
| Next.js production build | **Passed** (standalone output) |
| Frontend Playwright E2E | **23 passed** across 4 specs (`public`, `graph`, `behavior`, `evaluations`; Edge locally) |
| Alembic / seed idempotency / maintenance | Verified on SQLite |
| Clean-clone verification (commit `0548c8d`) | **Passed**: 334 tracked files, no `.env`/DB/runtime artifacts; backend 82 passed / 85.06% coverage, Ruff/Bandit clean; frontend `npm ci`, lint (`--max-warnings=0`), tsc, Vitest 92, build and Playwright 23 passed |
| Secret hygiene scan | Only `.env.example` tracked among secret-like names; CI grep clean; content scan hits synthetic fixtures only |
| Local CI workflow validation | PyYAML parse, 6 jobs/steps, paths/scripts and local Ruff/Bandit/secret-check equivalents verified; `actionlint` unavailable |
| Markdown links (40 tracked files) / `git diff --check` | 0 missing targets / clean |
| `docs/RESEARCH_REPORT.md` structure | Exactly 18 numbered `##` sections |
| Container image builds (CI) | **Passed** — backend and frontend images built in GitHub Actions run #2 (not pushed) |
| Docker Compose / live containers / live sandbox | **Not verified** — Docker absent locally; Compose, runtime and sandbox not run |
| Live PostgreSQL/Supabase | **Not verified** — SQLite/unit coverage only |
| Live Neo4j sync | **Not verified** — fake-driver tests only |
| GitHub Actions CI | **Passing** — [run #2](https://github.com/akshaykasi/MCPGuard/actions/runs/52688646957) on `cbd81b8`: all 6 jobs passed |

## Remaining external verification gates

These are documented blockers, not hidden work items; none were claimed as
verified in this environment:

1. Build and start the Compose stack with production secrets; verify container
   health checks, frontend/backend connectivity, WebSocket through the proxy and
   the deployment acceptance checklist in `docs/DEPLOYMENT.md`.
2. Run Alembic upgrade/seed/maintenance against a disposable **PostgreSQL** (or
   Supabase) instance and verify the schema/migration path on the target engine.
3. Verify live **Neo4j** sync with an available server and confirm parameterized
   Cypher compatibility; keep NetworkX authoritative if sync fails.
4. Execute the **Docker sandbox** path against a local image once Docker is
   available, confirming fail-closed behavior, limits and audit redaction live.
5. Publish/deploy container images to a target environment and verify the
   deployed stack (CI builds images only; nothing was pushed or deployed).
6. Before a public/research release: configure a private security-reporting
   channel (per `docs/DISCLOSURE.md`), run an independent penetration test and
   load/soak test, and add an independently authored holdout for evaluation.
