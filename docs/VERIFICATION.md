# Verification record

This document records what was verified for the current MCPGuard implementation (last refreshed 2026-12-30). Commands are reproducible from a clean checkout with the local setup in [SETUP.md](SETUP.md).

## Summary

| Check | Result |
| --- | --- |
| Backend pytest suite | **82 passed** (`backend/tests`, ~105–150 s) |
| Backend coverage (`--cov=app`) | **85%** — CI and local gate require ≥ 80% |
| Ruff lint | Clean |
| Bandit static security scan | Clean (`-q -r app -x app/tests -ll`) |
| Semgrep (`p/python`, `p/typescript`, `p/secrets`) | Clean (isolated tool environment; not a backend requirement) |
| Real MCP gateway suite (`scripts/verify_gateway.py`) | **21/21 checks passed** |
| Demo workflow (`scripts/demo_workflow.py`) | **31 passed, 0 failed** (live local run 2026-12-29) |
| MCPBench-Security artifacts | Committed for test, validation and train; pinned in tests |
| Frontend TypeScript (`tsc --noEmit`) | Passed |
| Frontend ESLint | **0 errors, 0 warnings** (`--max-warnings=0`) |
| Frontend Vitest | **11 files / 92 tests passed** |
| Next.js production build | **Passed** (standalone output) |
| Frontend Playwright E2E | **23 passed** across 4 specs (`PLAYWRIGHT_CHANNEL=msedge` locally; GitHub Actions run #2 passed with bundled Chromium) |
| Alembic initial migration + later migration | Verified on SQLite databases |
| Seed idempotency | Verified by repeated `scripts/seed_database.py` runs |
| Maintenance retention/dataset/benchmark | Verified on disposable and local databases |
| Clean-clone verification (commit `0548c8d`) | **Passed**: fresh local clone, 334 tracked files, no `.env`/DB/runtime artifacts; backend 82 passed / 85.06% coverage, Ruff/Bandit clean; frontend `npm ci`, lint, TypeScript, Vitest 92, production build and Playwright 23 passed |
| Secret hygiene scan | Only `.env.example` tracked among secret-like names; CI file-name check clean; content hits are synthetic fixtures only |
| Local CI workflow validation | PyYAML parse, 6 jobs/steps, referenced paths/scripts and local Ruff/Bandit/secret-check equivalents verified; `actionlint` unavailable |
| Container image builds (CI) | **Passed** — backend and frontend images built in GitHub Actions run #2 (not pushed) |
| Docker Compose, live containers and live sandbox | **Not verified** — Docker was unavailable locally; Compose, container runtime and sandbox were not run |
| Neo4j live sync | **Not verified** — unit-tested with fake driver only |
| PostgreSQL live schema | **Not verified** — Alembic verified on SQLite only |
| GitHub Actions CI | **Passing** — [run #2](https://github.com/akshaykasi/MCPGuard/actions/runs/52688646957) on `cbd81b8`: all 6 jobs passed (run #1 failure causes fixed in `cbd81b8`) |

## Backend test suite

```powershell
cd E:\MCPGuard
$env:PYTHONPATH = "E:\MCPGuard\backend"
.venv\Scripts\python.exe -m pytest backend\tests -q --cov=app --cov-report=term-missing
```

Latest result: **82 passed**, coverage **85%** (two third-party deprecation warnings are not failures). Tests start a real uvicorn ASGI app on an ephemeral port with a dedicated SQLite database and temporary local identities; they do not use developer `.env` credentials.

| File | Verifies |
| --- | --- |
| `test_auth.py` | Login, HttpOnly cookie, invalid credentials, inactive user, JWT errors, WS ticket single use. |
| `test_approvals.py` | Exact-argument binding, expiry, decision, atomic single consumption, replay rejection. |
| `test_gateway.py` | Real MCP initialize/list/call through the gateway, RBAC, approvals, redaction, response blocking, session binding. |
| `test_policies.py` | Deny-overrides semantics, priority, policy validation, dry-run behavior. |
| `test_lab.py` | Labelled 28-case corpus outcomes, synthetic origin, no live event/WebSocket emission, latest-run APIs. |
| `test_masking.py` | Secret/PII masking, structured key masking, error sanitization. |
| `test_management.py` | Server registration/discovery/baseline/trust, tool permissions, rate limits, users/clients, settings, exports, maintenance management behavior. |
| `test_graph.py` | 12 tests: causal graph rules (`GRP-001`–`GRP-004`), evidence paths, builder projection, dry-run analyze, Neo4j sync status/explicit sync with fakes, RBAC, OpenAPI. |
| `test_behavior.py` | 8 tests: causal features, constant-feature detection, idle-gap non-flagging, drift, engine persistence/artifact tamper, auto-training on 20th eligible live event, dry-run scoring, API/RBAC. |
| `test_benchmark.py` | 13 tests: dataset counts/splits/hashes, builder determinism, tamper rejection, zero overlap with semantic corpus, detached registry isolation, metric math, type-7 percentiles, pinned test-split confusion counts and known error cases, Evaluation API (lazy persistence, runs, exports, audit, OpenAPI). |
| `test_incidents.py` | 10 tests: CRUD/filters/pagination, sanitization, evidence snapshots, status workflow and resolution requirement, timeline, replay requirement, side-effect-free miss replay, semantic toggle, snapshot/current policy combinations, RBAC, audit. |
| `test_reports_models_sandbox.py` | 12 tests: reports (RBAC, window deltas, Markdown/CSV exports, audit redaction, empty states), models inventory/semantic/behavior/versions and artifact tamper/missing/traversal cases, sandbox status/argv/fail-closed/unavailable path/mocked execution/timeout clamping, health components and graceful degradation. |

## Static analysis

```powershell
cd E:\MCPGuard\backend
..\.venv\Scripts\python.exe -m ruff check app tests ../scripts ../mcp_servers
..\.venv\Scripts\python.exe -m bandit -q -r app -x app/tests -ll
```

- Ruff: clean across backend, tests, scripts and bundled MCP servers.
- Bandit (`-ll`): clean; subprocess uses in the sandbox runner and upstream launcher contain targeted `# nosec` annotations with justification.

Semgrep was installed in an **isolated** virtual environment (not the project `.venv`) because Semgrep pins an older `mcp` release than the gateway requires:

```powershell
$env:SEMGREP_SETTINGS_FILE = "E:\mcpguard-local\semgrep-settings.yml"
E:\mcpguard-local\semgrep-venv\Scripts\semgrep.exe scan --config p/python --config p/secrets --metrics=off --quiet --error --exclude tests backend\app scripts mcp_servers
E:\mcpguard-local\semgrep-venv\Scripts\semgrep.exe scan --config p/typescript --config p/secrets --metrics=off --quiet --error --exclude node_modules --exclude .next --exclude __tests__ --exclude e2e --exclude test-results --exclude playwright-report frontend
```

Both scans completed with no findings. The `.github/workflows/ci.yml` `semgrep` job encodes the same install and scan commands.

## Real MCP gateway suite

Prerequisites: backend running on `127.0.0.1:8000`; `research_lab_server.py` registered, tested, baseline-approved, trusted and enabled; `ADMIN_EMAIL`, `ADMIN_PASSWORD` and `DEMO_CLIENT_KEY` present in `.env`.

```powershell
.venv\Scripts\python.exe scripts\verify_gateway.py
```

Latest output:

```text
PASS  research lab is trusted and enabled
PASS  MCP initialize negotiated
PASS  tools/list returns namespaced upstream tools
PASS  gateway issues an MCP session id
PASS  allowed real stdio tool call returns upstream data
PASS  RBAC policy blocks before forwarding
PASS  sensitive tool requires approval and returns an approval id
PASS  approval decision accepted
PASS  approved exact-argument retry executes
PASS  consumed approval does not execute again
PASS  approval is marked consumed after execution
PASS  consumed approval cannot be approved or replayed
PASS  response prompt-injection is blocked
PASS  MCP session cannot be reused with another credential
PASS  analyst may call customer profile
PASS  PII is redacted in the returned content
PASS  viewer may use read-only tools
PASS  viewer may not use mutating tools
PASS  gateway rejects unauthenticated MCP requests
PASS  temporary client … deactivated
PASS  temporary client … deactivated
{"passed": 21, "failed": 0}
```

What this proves:

- The gateway is a real MCP Streamable HTTP endpoint using the official SDK, not a REST simulation.
- The gateway negotiates a session, issues an `Mcp-Session-Id`, and calls the real stdio upstream through the official client.
- Namespaced tools expose the approved inventory.
- A policy/RBAC denial happens before forwarding.
- A sensitive operation creates an approval; approval allows exactly one execution; replay and re-approval are blocked; consumption is persisted.
- Prompt-injection content in a tool **response** is withheld before it reaches the client.
- PII in an otherwise allowed response is redacted.
- Viewer read-only enforcement works.
- Missing credentials are rejected at the transport.
- A session ID cannot be reused with another client's key.

## Demo workflow

The synthetic mock servers and 31-check walkthrough are documented in [DEMO.md](DEMO.md). Verified on 2026-12-29 against a live local backend on `127.0.0.1:8000` with the seeded SQLite database:

```powershell
.venv\Scripts\python.exe scripts\demo_workflow.py
```

Result: `{"passed": 31, "failed": 0}`. Coverage includes server discovery/baseline/enable, allowed calls, destructive-action approval and exact retry, DLP block (`SEN-001`), response injection block (`DET-800`), graph block (`GRP-001`), RBAC denial, approval consumption/replay/single-use guards, PII redaction, viewer read-only block, and auto-training of an active behavioral profile with a persisted `iforest-*` model version after 20 live allowed calls. Temporary clients are deactivated in cleanup.

## Benchmark verification

```powershell
.venv\Scripts\python.exe evaluation\datasets\build_mcpbench_security.py
.venv\Scripts\python.exe evaluation\experiments\run_benchmark.py --split test --tag mcpbench_security_test
.venv\Scripts\python.exe evaluation\experiments\run_benchmark.py --split validation --tag mcpbench_security_validation
.venv\Scripts\python.exe evaluation\experiments\run_benchmark.py --split train --tag mcpbench_security_train
```

- Builder is deterministic and reproduces the committed dataset SHA-256 `da484f22be81e5019c3f680833d0a842793fae2faa9cb4d998bf1d5709f5f3f9`.
- Committed artifacts exist for all three splits (JSON/Markdown/summary CSV/cases CSV). Logical results are pinned in `backend/tests/test_benchmark.py`; latency values are machine-specific.
- Headline test split (`full_mcpguard`): accuracy 0.9697, precision 0.9565, recall 1.0000, F1 0.9778, FPR 0.0909, ASR 0.0000, benign completion 0.9091, exact decision 0.9394 (TP/FP/FN/TN 22/1/0/10), median 14.80 ms, P95 38.23 ms, overhead 14.78 ms. Recall and overhead targets met; FPR and benign-completion targets missed due to benign hard-negative `MCPB-068` (`DET-001`). See [BENCHMARK.md](BENCHMARK.md).
- Validation: `full_mcpguard` 16/16 exact, all targets met (median 17.48 ms). Train: 19 TP / 2 FN / 10 TN.
- Artifacts were regenerated on 2026-12-29 after correcting an erroneous classifier-note string in the harness; logical counts were unchanged and the latency values above come from the committed 2026-12-29 files.

## Frontend quality gates

```powershell
cd E:\MCPGuard\frontend
node node_modules/typescript/bin/tsc --noEmit
node node_modules/eslint/bin/eslint.js . --max-warnings=0
node node_modules/vitest/vitest.mjs run
$env:NEXT_PUBLIC_BACKEND_URL = "http://localhost:8000"
$env:NEXT_PUBLIC_WS_URL = "ws://localhost:8000"
$env:NEXT_PUBLIC_GITHUB_URL = ""
node node_modules/next/dist/bin/next build
$env:PLAYWRIGHT_CHANNEL = "msedge"
node node_modules/@playwright/test/cli.js test
```

- TypeScript: passed.
- ESLint: 0 errors, 0 warnings; `npm run lint` enforces `--max-warnings=0`.
- Vitest: **11 files / 92 tests passed** (badges, behavior helpers, evaluation dataset explorer/helpers/leaderboard/run banner/run detail, landing page, API client, utils, public health badge).
- Next.js production build: passed with standalone output; public URLs are build-time (`NEXT_PUBLIC_*`), including optional `NEXT_PUBLIC_GITHUB_URL`.
- Playwright: **23 tests passed** across `e2e/public.spec.ts`, `graph.spec.ts`, `behavior.spec.ts`, `evaluations.spec.ts` using the built app on port 3100 with Microsoft Edge (`PLAYWRIGHT_CHANNEL=msedge`). CI installs Chromium and runs without that override.
- The dashboard uses server page wrappers with client view components and `instant = false` to avoid Next's instant-navigation warnings while data loads after session bootstrap.

## Pre-release hardening (2026-12-29)

Commit `0548c8d` applied the local pre-release hardening pass:

- **Frontend lint gate.** The 20 ESLint warnings were removed without relaxing rules: unused imports were deleted (`frontend/lib/api.ts` `Incident`, `frontend/e2e/support/fixtures.ts` `makeMetrics`) and 12 test fetch mocks were typed as `vi.fn<typeof fetch>`. `npm run lint` now runs `eslint --max-warnings=0`, so warnings fail the gate.
- **CI hardening.** `.github/workflows/ci.yml` now runs `ruff check app tests ../scripts ../mcp_servers`, matching the verified local command, and the secret-hygiene step rejects tracked `.env*` files (except `.env.example`), `.db`/`.sqlite`/`.sqlite3` variants (including `-wal`/`-shm`) and `models/behavior/` runtime artifacts.
- **Static container fixes.** `backend/Dockerfile` copies the committed `models/` and `evaluation/datasets/` assets needed by the semantic layer, Evaluation Lab and health summaries, and its health check probes `/api/v1/health`. `.dockerignore` excludes `frontend/.env*`, `models/behavior` and `evaluation/results`. These edits were statically reviewed at the time; Docker was unavailable locally, and both images later built successfully in GitHub Actions CI (run #2).

### Clean-clone verification

A fresh local clone of commit `0548c8d` was created without ignored files (no `.env`, `.venv`, `node_modules`, SQLite database or runtime behavior artifacts; 334 tracked files) and all gates were run in it:

| Gate | Result |
| --- | --- |
| Backend pytest with coverage | **82 passed**, **85.06% coverage** (gate >= 80%) |
| Ruff / Bandit (`-ll`) | Clean / clean |
| Frontend `npm ci` | Completed (570 packages) from the lockfile |
| Frontend ESLint (`npm run lint`) | Clean with `--max-warnings=0` |
| Frontend TypeScript (`tsc --noEmit`) | Passed |
| Frontend Vitest | **11 files / 92 tests passed** |
| Next.js production build | Passed (standalone output) |
| Playwright E2E (`PLAYWRIGHT_CHANNEL=msedge`) | **23 passed** |

### Secret checks

- `git ls-files` for the clean clone (334 files) matched only `.env.example` among secret-like file names; no `.env*` file, database file or `models/behavior/` runtime artifact is tracked.
- The CI secret-check pipeline (excluding `.env.example`) returned no matches and passed synthetic cases covering `.env`, `frontend/.env.local`, `backend/.env.production`, `.db`, `.sqlite3-wal` and `models/behavior/`.
- A content scan for AWS keys, GitHub/OpenAI/Slack tokens, Google API keys and private-key headers found only intentional synthetic fixtures in `backend/app/services/seed.py`, `backend/tests/test_masking.py`, `evaluation/datasets/build_mcpbench_security.py` and the generated `evaluation/datasets/mcpbench_security_v1.json`. No real credentials were found.

### Local CI workflow validation

`.github/workflows/ci.yml` was parsed with PyYAML and checked structurally: six jobs (`backend`, `semgrep`, `frontend`, `e2e`, `dependency-scan`, `docker-build`) each have a runner and steps with either `uses` or `run`; the referenced `backend/requirements-dev.txt`, `frontend/package-lock.json`, `backend/Dockerfile`, `frontend/Dockerfile` and npm scripts (`lint`, `test:run`, `build`, `test:e2e`) exist. The local equivalents of the backend lint, Bandit and secret-check commands passed. `actionlint` is not installed locally, so no dedicated workflow linter was run. The workflow later executed on GitHub; see the next section.

### GitHub Actions execution (2026-12-30)

- The repository is published at <https://github.com/akshaykasi/MCPGuard>; local `main` tracks `origin/main`.
- **Run #1** ([52545299880](https://github.com/akshaykasi/MCPGuard/actions/runs/52545299880), commit `7a50bc3`) passed the backend, Semgrep, frontend and dependency/secret-hygiene jobs but failed two jobs. Failure logs required GitHub sign-in (the unauthenticated log API returned 403); job/step metadata plus the local toolchain identified both causes:
  - Playwright E2E failed at `npx playwright install --with-deps chromium` because `ubuntu-latest` has migrated to Ubuntu 26.04, while Playwright 1.55 supports only Ubuntu 20.04/22.04/24.04. Commit `cbd81b8` pins the `e2e` job to `ubuntu-24.04` with an explanatory comment.
  - The frontend container build failed at the runner stage `COPY --from=builder /app/public ./public` because `frontend/public` is empty locally and empty directories are not tracked, so it was absent in a clean checkout. Commit `cbd81b8` makes the builder run `mkdir -p public && npm run build`.
- **Run #2** ([52688646957](https://github.com/akshaykasi/MCPGuard/actions/runs/52688646957), commit `cbd81b8`) succeeded: all six jobs passed — backend lint/Bandit/pytest+coverage, Semgrep, frontend ESLint/typecheck/Vitest/build, Playwright E2E (bundled Chromium on `ubuntu-24.04`), dependency/secret hygiene, and both container image builds (backend and frontend; build-only, not pushed).
- `actionlint` remains unavailable locally. Docker remains unavailable locally, so Docker Compose and live container/sandbox execution remain unverified deployment gates; CI only builds images.

## Browser-verified workflows (manual and automated)

The following have been exercised against the running stack at `http://localhost:3000` through prior manual sessions and/or committed Playwright specs:

1. **Public landing and login** — public `/` renders live health badge without auth; login redirects to `/overview`; console pages require session.
2. **Server lifecycle** — register `research_lab_server.py`, real discovery of nine tools, baseline approval, trusted state, enablement, gateway exposure of nine namespaced tools, then delete.
3. **Protocol state** — negotiated protocol version (`2025-11-25` for `mcp==1.30.0`) displayed alongside server info.
4. **Tool permissions** — save role/client ACLs, argument restrictions and rate limits; clearing a rate limit persists as `null`.
5. **Policies** — create v1, edit to v2, production dry-run including draft block, precedence, delete when unreferenced.
6. **Security Lab** — run the 28-case corpus; 27 passed, 1 expected FP (`DET-001`), TP 21 / FP 1 / FN 0 / TN 6, `security_lab` origin.
7. **Research Analytics** — aggregate metrics, corpus CSV export, lexical benchmark (224 scans in the captured run).
8. **Evaluation Lab** — dataset explorer, baseline leaderboard, run detail dialog, exports; covered by Vitest + Playwright `evaluations.spec.ts`.
9. **Threat Graph** — graph load, node/edge display, dry-run analyze; covered by Playwright `graph.spec.ts`.
10. **Agent Behavior** — overview, profiles/subjects, dry-run score, train dialog; covered by Playwright `behavior.spec.ts`.
11. **Incidents** — create incident with linked event, inspect evidence/timeline, run sanitized replay, resolve with required summary.
12. **Approvals** — decide approval from dashboard and confirm linked event/decision state updates.
13. **Reports / Models / Audit** — load reports, download exports, inspect model inventory and audit log rows.
14. **Audit Logs** — filter and export CSV; downloaded file contains real audit rows and an `export` audit record is written.
15. **Live Traffic** — real live events, WebSocket ticket, event detail with structured risk breakdown and policy matches.
16. **Threat Intelligence** — aggregated threats and threat detail.
17. **Settings** — update runtime setting with validation, persistence, audit and effective configuration.
18. **Identity** — create/deactivate dashboard users and MCP clients; rotate keys; plaintext shown once.

## Schema and data tooling

- Alembic migrations (`c8a096128e6f` initial + later tables for graph/behavior/evaluation/incidents) were applied to fresh SQLite databases and checked against SQLAlchemy metadata.
- `scripts/seed_database.py` was run twice; the second run inserted no new reference rows. It creates roles, rules, policies, settings, 28 lab cases, the administrator and the optional demo client, and states that no traffic/research is generated.
- `scripts/maintenance.py status`, `retention` (dry run), `retention --apply`, `dataset` and `benchmark` were exercised. Retention wrote a `maintenance.retention` audit record and preserved threats/approvals.
- CSV exports were downloaded and inspected for real rows and expected columns.

## Production build and containers

- `frontend/.next/standalone` is produced by the Next.js build.
- `backend/Dockerfile` uses a non-root user, a health check on `/api/v1/health`, and an entrypoint that can run Alembic and explicit seeding; it copies the committed `models/` and `evaluation/datasets/` assets. `.dockerignore` excludes `frontend/.env*`, `models/behavior` and `evaluation/results`.
- `frontend/Dockerfile` uses a multi-stage npm build, creates `public/` before the build and runs the standalone server.
- `docker-compose.yml` defines PostgreSQL 17, backend and frontend with health-gated dependencies and required secrets.
- `.github/workflows/ci.yml` defines jobs for backend (Ruff, Bandit, pytest coverage >= 80%), Semgrep (Python + TypeScript), frontend (ESLint with `--max-warnings=0`, tsc, Vitest, build), Playwright E2E (pinned to `ubuntu-24.04` for Playwright 1.55), dependency/secret hygiene and container image builds (build only, not pushed). `pip-audit` is non-blocking (`|| true`); npm audit is `--omit=dev --audit-level=critical`. GitHub Actions run #2 passed all six jobs on commit `cbd81b8`.

**Docker is unavailable locally**, so Docker Compose, live container execution and the live sandbox path were not run. Both container images build successfully in GitHub Actions CI (run #2, build-only, not pushed). PostgreSQL/Supabase and Neo4j live paths also remain unverified. Treat Compose/runtime, managed-database and Neo4j paths as required deployment gates; see [DEPLOYMENT.md](DEPLOYMENT.md).

## Negative checks performed

- Unauthenticated `/mcp/gateway` → `401`.
- Session ID used with a different key → `403`.
- Viewer calling a mutating tool → blocked.
- Developer calling an analyst-only customer tool → blocked by policy.
- Approval replay → blocked and marked consumed; second decision → `409`.
- Response containing injection instructions → withheld.
- Invalid/expired dashboard JWT → `401`; inactive user → `401`.
- Role without a permission → `403`.
- Malformed policy/rate-limit/settings payload → `422` with sanitized details.
- Backend unreachable through the Next proxy → `503` with a clear message.
- Semantic classifier artifact missing/corrupt → deterministic-rules fallback (unit tests).
- Behavior artifact tampered/missing → `cold_start` fallback (unit tests).
- Sandbox unavailable/disabled → `503` with explicit reason and no audit row; mocked available path sends code on stdin and audits without code/output.
- Incident resolve/close without resolution summary → `422`; replay with removed registry entries fails closed.

## Residual verification gaps

- Docker Compose, live container execution, live PostgreSQL, live Neo4j sync and live Docker sandbox execution were not exercised locally (container images build in CI).
- GitHub Actions CI executes on GitHub and run #2 passed all six jobs; `actionlint` remains unavailable locally, and run #1 failure logs required GitHub sign-in.
- No independent penetration test, DAST, fuzzing, load/soak or chaos testing.
- Behavioral benchmark baselines are fitted per scenario in untimed preparation; online training is covered by tests and the demo, not the benchmark.
- Email notifications are preferences only; no external delivery is implemented.
