# Verification record

This document records what was verified for the current MCPGuard implementation. The
commands are reproducible from a clean checkout with the local setup in
[SETUP.md](SETUP.md).

## Summary

| Check | Result |
| --- | --- |
| Backend pytest suite | **27 passed** |
| Real MCP gateway suite (`scripts/verify_gateway.py`) | **21/21 checks passed** |
| Frontend ESLint | **0 errors, 0 warnings** |
| Next.js production build | **Passed** (standalone output) |
| Alembic initial migration | Verified on a fresh SQLite database |
| Seed idempotency | Verified by repeated `scripts/seed_database.py` runs |
| Maintenance retention/dataset/benchmark | Verified on disposable and local databases |
| End-to-end dashboard workflows | Verified in a real browser session |
| Docker Compose execution | **Not verified** — Docker was unavailable in the development environment |

## Backend test suite

```powershell
cd E:\MCPGuard
$env:PYTHONPATH = "E:\MCPGuard\backend"
.venv\Scripts\python.exe -m pytest backend\tests -q
```

Result at the last run: `27 passed` (with two third-party deprecation warnings from
FastAPI/httpx, not test failures).

Coverage areas by file:

| File | Verifies |
| --- | --- |
| `test_auth.py` | Login, HttpOnly cookie, invalid credentials, inactive user, JWT errors, WS ticket single use. |
| `test_approvals.py` | Exact-argument binding, expiry, decision, atomic single consumption, replay rejection. |
| `test_gateway.py` | Real MCP initialize/list/call through the gateway, RBAC, approvals, redaction, response blocking, session binding. |
| `test_policies.py` | Deny-overrides semantics, priority, policy validation, dry-run behavior. |
| `test_lab.py` | Labelled corpus outcomes, synthetic origin, no live event/WebSocket emission, latest-run APIs. |
| `test_masking.py` | Secret/PII masking, structured key masking, error sanitization. |
| `test_management.py` | Server registration/discovery/baseline/trust, tool permission updates, explicit rate-limit clearing, protocol version persistence, users/clients, settings, exports, maintenance-related management behavior. |

The suite starts a real uvicorn ASGI app on an ephemeral port with a dedicated SQLite
database and temporary local identities. It does not use developer `.env` credentials.

## Real MCP gateway suite

Prerequisites: backend running on `127.0.0.1:8000`; `research_lab_server.py` registered,
tested, baseline-approved, trusted and enabled; `ADMIN_EMAIL`, `ADMIN_PASSWORD` and
`DEMO_CLIENT_KEY` present in `.env`.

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

- The gateway is a real MCP Streamable HTTP endpoint using the official SDK, not a REST
  simulation.
- The gateway negotiates a session, issues an `Mcp-Session-Id`, and calls the real stdio
  upstream through the official client.
- Namespaced tools expose the approved inventory.
- A policy/RBAC denial happens before forwarding.
- A sensitive operation creates an approval; approval allows exactly one execution;
  replay and re-approval are blocked; consumption is persisted.
- Prompt-injection content in a tool **response** is withheld before it reaches the
  client.
- PII in an otherwise allowed response is redacted.
- Viewer read-only enforcement works.
- Missing credentials are rejected at the transport.
- A session ID cannot be reused with another client's key.

## Frontend quality gates

```powershell
npm --prefix frontend run lint
npm --prefix frontend run build
```

- ESLint completed with no findings.
- The production build completed with `output: "standalone"` and generated the
  optimized server bundle.
- The dashboard uses server page wrappers with client view components and
  `instant = false` to avoid Next's instant-navigation warnings while data loads after
  session bootstrap.

## Browser-verified workflows

The following were exercised against the running stack at `http://localhost:3000` with
DOM/network assertions and dialogs:

1. **Server lifecycle** — register `research_lab_server.py`, real discovery of nine
   tools, baseline approval, trusted state, enablement, gateway exposure of nine
   namespaced tools, then delete.
2. **Protocol state** — after a fresh connection test, server detail displays the
   negotiated protocol version (`2025-11-25` for `mcp==1.30.0`) alongside server info.
3. **Tool permissions** — save role/client ACLs, argument restrictions and rate limits;
   clearing a rate limit persists as `null` rather than silently restoring 30.
4. **Policies** — create v1, edit to v2, run a production dry-run including a draft
   block, confirm precedence, delete when unreferenced.
5. **Security Lab** — run the 28-case corpus; latest run: 27 passed, 1 expected
   false-positive (`DET-001` on the deliberately tricky benign security memo), TP 21,
   FP 1, FN 0, TN 6; results stored with `security_lab` origin.
6. **Research Analytics** — load aggregate metrics; export the labelled corpus CSV;
   run a lexical benchmark (224 scans in the captured run).
7. **Audit Logs** — filter and export CSV; downloaded file contains real audit rows and
   an `export` audit record is written.
8. **Live Traffic** — load real live events, connect the WebSocket, inspect event
   detail including structured risk breakdown and policy matches.
9. **Threat Intelligence** — load aggregated threats and inspect threat detail.
10. **Settings** — update a runtime setting and confirm validation, persistence,
    audit and effective configuration.
11. **Identity** — create/deactivate dashboard users; create/deactivate MCP clients;
    rotate keys; verify plaintext is shown once.
12. **Approval dialog** — decide an approval from the dashboard and confirm the linked
    event/decision state updates.

Screenshots could not be captured because the desktop window was not visible in the
test harness; DOM inspection, network responses and dialogs were used instead.

## Schema and data tooling

- Alembic initial migration `c8a096128e6f_initial_schema.py` was applied to a fresh
  SQLite database and compared with the SQLAlchemy metadata.
- `scripts/seed_database.py` was run twice; the second run inserted no new reference
  rows. It creates roles, rules, policies, settings, 28 lab cases, the administrator and
  the optional demo client, and explicitly states that no traffic/research is generated.
- `scripts/maintenance.py status`, `retention` (dry run), `retention --apply`,
  `dataset` and `benchmark` were exercised. Retention wrote a `maintenance.retention`
  audit record and preserved threats/approvals.
- CSV exports were downloaded and inspected for real rows and expected columns.

## Production build and containers

- `frontend/.next/standalone` is produced by `npm run build`.
- `backend/Dockerfile` uses a non-root user, a health check and an entrypoint that can
  run Alembic and explicit seeding.
- `frontend/Dockerfile` uses multi-stage npm build and the standalone server.
- `docker-compose.yml` defines PostgreSQL 17, backend and frontend with health-gated
  dependencies and required secrets.

**Docker was not installed in the original environment.** The Dockerfiles and Compose
file were statically reviewed but container builds and runtime orchestration were not
executed. Treat container verification as a required deployment gate; see
[DEPLOYMENT.md](DEPLOYMENT.md).

## Negative checks performed

- Unauthenticated `/mcp/gateway` → `401`.
- Session ID used with a different key → `403`.
- Viewer calling a mutating tool → blocked.
- Developer calling an analyst-only customer tool → blocked by policy.
- Approval replay → blocked and marked consumed; second decision → `409`.
- Response containing injection instructions → withheld.
- Invalid/expired dashboard JWT → `401`; inactive user → `401`.
- Role without a permission → `403`.
- Malformed policy/rate-limit/settings payloads → `422` with sanitized details.
- Backend unreachable through the Next proxy → `503` with a clear message.

## Residual verification gaps

- No automated browser test suite is committed; browser checks were manual/scripted
  through the agent harness.
- No load, soak, fuzz or chaos testing was performed.
- No independent penetration test or SAST/DAST/dependency scan is included.
- Multi-replica behavior and the PostgreSQL path were not exercised in Docker; the
  PostgreSQL schema and SQLAlchemy URL are covered by design and migration review only.
- Email notifications are preferences only; no external delivery is implemented.
