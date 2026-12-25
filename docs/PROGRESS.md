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
| 6 — Enterprise Dashboard | Landing page, new pages (graph, behavior, approvals, evaluation, incidents, reports), navigation, states | Not started (backend APIs ready) | Dashboard shows only backend data |
| 7 — Evaluation Lab | MCPBench-Security dataset (50–100 scenarios, splits), 5 baselines, metrics, exports, UI | In progress (backend/CLI done; dashboard page pending) | Experiments reproducible via documented commands |
| 8 — Incident Management | Incidents, evidence, timeline, notes, sanitized policy replay, UI | In progress (backend/API done; dashboard page pending) | Synthetic incident investigated and safely replayed |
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

### Phase 7 — MCPBench-Security evaluation lab (backend, dataset, CLI and docs done; dashboard page pending)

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
- **Official artifacts** in `evaluation/results/` for test, validation and train. Test
  split (33 scenarios) measured: `full_mcpguard` accuracy 0.9697, precision 0.9565,
  recall 1.0000, F1 0.9778, FPR 0.0909, ASR 0.0000, benign completion 0.9091, exact
  decision accuracy 0.9394 (22/1/0/10), median 17.20 ms, P95 40.61 ms, overhead
  17.19 ms. Proposed targets: recall and overhead met; **FPR and benign completion
  not met** because benign `MCPB-068` (defensive quotation) is blocked by `DET-001`.
  `MCPB-014` is a TP but fails exact-decision matching (block vs expected
  require_approval). Behavioral cases `MCPB-049`/`MCPB-051` are recovered only by
  `full_mcpguard`; graph adds `GRP-001` on `MCPB-041`/`042` and `GRP-004` on
  `MCPB-047`. Validation: `full_mcpguard` 16/16 exact, all targets met. Train:
  19/0/2/10, recall 0.9048. Results were not tuned; see `docs/BENCHMARK.md`.
- **Evaluation API** (`backend/app/services/evaluation_service.py`,
  `backend/app/api/routers/evaluations.py`): lazy idempotent dataset persistence with
  stored-SHA verification, `GET /evaluations/overview`, `GET /evaluations/datasets`,
  `GET /evaluations/dataset`, `POST /evaluations/runs` (201, audited
  `evaluation.run.create`), `GET /evaluations/runs`, `GET /evaluations/runs/{id}`,
  `GET /evaluations/runs/{id}/export?format=json|csv|markdown` (audited
  `evaluation.run.export`), RBAC (`evaluations:read`/`evaluations:write`), rows marked
  `data_origin="evaluation"`.
- **Docs**: `docs/DATASET_CARD.md`, `docs/BENCHMARK.md`, `evaluation/README.md`.
- **Tests**: `backend/tests/test_benchmark.py` — 13 tests covering dataset
  integrity/determinism/tamper rejection/no corpus overlap, registry isolation and
  metadata agreement, metric math, pinned test-split reference results and known
  failure explanations, and the Evaluation API (RBAC, lazy persistence, run
  persistence, overview, detail, exports, audit, OpenAPI).

### Phase 8 — Incident management and sanitized replay (backend/API done; dashboard page pending)

- **Service** (`backend/app/services/incidents.py`): incident CRUD, evidence capture,
  synthesized timeline and sanitized in-memory replay.
  - Create links existing request events (deduplicated; unknown ids → 422), validates an
    active assignee, sets `risk_score` to the maximum linked event score, and captures a
    control snapshot per linked event: sanitized `event_snapshot`, enabled
    `policy_snapshot` (detached documents, not text-sanitized so policy regexes stay
    replayable), `config_snapshot` (`risk_weights`, `thresholds`, `semantic_threshold`),
    `captured_at` and `snapshot_meta` (`snapshot_policy_count`, `event_sha256`).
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
  missing-snapshot skip, summary and OpenAPI contract.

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

### Verification snapshot

- `pytest backend/tests -q` → **82 passed** in 105.62s (includes graph 12, behavior 8,
  benchmark 13, lab 1, incidents 10, reports/models/sandbox/health 12).
- `ruff check backend/app backend/tests scripts evaluation/experiments/run_benchmark.py evaluation/datasets/build_mcpbench_security.py` → clean.
- Sandbox live execution path remains unverified (no Docker in environment); tests
  mock `probe_docker`/`probe_image`/`run_sandbox` only and never execute code.
- No behavior artifacts left under `models/` after test teardown.

### Next

- Frontend landing + new dashboard pages (graph, behavior, evaluation lab, incidents,
  reports, models, approvals, settings risk fields), navigation, states,
  Vitest/Playwright tests; move dashboard overview to `/overview` and make `/` public.
- Docs (research report, model cards, ADRs, threat model, ER diagram, incident response,
  disclosure, portfolio deliverables).
- Mock MCP servers + demo workflow; security scans (Bandit/Semgrep) and coverage
  report; CI workflow verification; commit hygiene.
