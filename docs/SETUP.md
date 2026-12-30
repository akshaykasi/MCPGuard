# Setup and local development

This guide sets up MCPGuard on Windows with PowerShell, then covers Unix and
production-migration variants.

## Prerequisites

| Tool | Tested version | Notes |
| --- | --- | --- |
| Python | 3.10.5 | 3.10+ supported; the Docker image uses 3.12. |
| Node.js | 24.21.0 | Next.js 16 requires Node 20.9+; Node 22+ recommended. |
| npm | 11.19.0 | `package-lock.json` is committed; use `npm ci`. |
| PowerShell | 5.1+ | Commands below assume Windows PowerShell. |
| Docker | optional | Compose assets exist but Docker was unavailable in the original environment. |

No PostgreSQL installation is needed for local development. SQLite is the default.

## 1. Install dependencies

From `E:\MCPGuard`:

```powershell
py -3.10 -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
npm --prefix frontend ci
```

`backend/requirements.txt` contains runtime dependencies. `requirements-dev.txt`
adds pytest, pytest-asyncio and pytest-cov. The MCP SDK used by both the gateway and
the bundled research server is `mcp==1.30.0`.

## 2. Create configuration

```powershell
powershell -ExecutionPolicy Bypass -File scripts\generate_env.ps1
```

This creates a git-ignored `.env` with a random JWT secret, administrator password,
demo MCP API key and local settings. The credentials are printed once. To print them
again from the local file:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\show_dev_credentials.ps1
```

Do not commit `.env`. `scripts/generate_env.ps1` refuses to overwrite an existing file
unless `-Force` is passed; regenerating invalidates existing JWTs and the seeded demo
client key.

### Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite+aiosqlite:///./mcpguard.db` | Relative SQLite paths resolve against `backend/`. Use an absolute URL for PostgreSQL/Supabase. |
| `AUTO_BOOTSTRAP` | `true` in the template | Create tables and seed on startup. Set `false` in production. |
| `JWT_SECRET` | required | At least 32 characters. Validated at startup. |
| `ACCESS_TOKEN_MINUTES` | `480` | Dashboard session lifetime. |
| `WS_TICKET_SECONDS` | `60` | Single-use WebSocket ticket lifetime. |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | generated | Initial administrator; created only when absent. |
| `DEMO_CLIENT_KEY` / `DEMO_CLIENT_NAME` | generated | Optional seeded MCP client. Must start with `mcp_` and be at least 32 characters. |
| `ALLOWED_SERVER_ROOT` | `./mcp_servers` | Only Python entrypoints under this directory may run as stdio upstreams. |
| `ALLOWED_HTTP_SERVER_HOSTS` | empty | Comma-separated hostnames allowed as Streamable HTTP upstreams. Empty denies all. |
| `UPSTREAM_TIMEOUT_SECONDS` | `20` | MCP discovery/call timeout. |
| `MAX_TOOL_ARGUMENTS_BYTES` | `64000` | Argument inspection and processing bound. |
| `MAX_INSPECTED_RESPONSE_BYTES` | `256000` | Maximum response content inspected. |
| `MODEL_DIR` | `./models` | Model artifact directory, resolved relative to the repository root. Holds the semantic classifier and runtime `behavior/` artifacts; restrict write access. |
| `GRAPH_BACKEND` | `networkx` | Local graph source of truth. Neo4j sync is optional and explicit. |
| `NEO4J_URI` | empty | Optional Neo4j URI; sync is only attempted when set. |
| `NEO4J_USER` / `NEO4J_PASSWORD` | `neo4j` / empty | Neo4j credentials when sync is configured. |
| `NEO4J_DATABASE` | `neo4j` | Neo4j database name. |
| `SANDBOX_ENABLED` | `false` | Optional Docker snippet sandbox. Disabled and fail-closed by default. |
| `SANDBOX_IMAGE` | `mcpguard-sandbox:local` | Locally present image used when the sandbox is enabled; images are never pulled automatically. |
| `SANDBOX_TIMEOUT_SECONDS` | `30` | Maximum sandbox execution time; requested timeouts are clamped to this value. |
| `SANDBOX_MEMORY_LIMIT` | `256m` | Container memory limit. |
| `SANDBOX_CPU_LIMIT` | `0.5` | Container CPU limit. |
| `SANDBOX_PIDS_LIMIT` | `64` | Container PID limit. |
| `CORS_ORIGINS` | localhost:3000, 127.0.0.1:3000 | Allowed dashboard/browser origins. |
| `RATE_LIMIT_PER_MINUTE` | `30` | Default policy ceiling exposed to the policy editor. |
| `BLOCKED_BURST_THRESHOLD` | `5` | Blocked events in 60s before a burst finding. |
| `FAILED_AUTH_THRESHOLD` | `10` | Gateway auth failures before 429 responses and an alert. |

Frontend wiring lives in `frontend/.env.local`:

```dotenv
BACKEND_URL=http://127.0.0.1:8000
NEXT_PUBLIC_BACKEND_URL=http://127.0.0.1:8000
NEXT_PUBLIC_WS_URL=ws://127.0.0.1:8000
```

`BACKEND_URL` is server-side (Next.js proxy). The `NEXT_PUBLIC_*` values are used by
the browser for direct links and the WebSocket.

## 3. Start the backend

In PowerShell window 1:

```powershell
cd E:\MCPGuard\backend
$env:PYTHONPATH = "E:\MCPGuard\backend"
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level warning
```

The backend loads `.env` from the repository root. On first startup with
`AUTO_BOOTSTRAP=true`, it creates the schema and seeds roles, detection rules,
policies, settings, the 28-case lab corpus, the administrator and the demo client. It
does **not** create request events, threats or research results.

Health check:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health
```

Expected: `status: ok`, database `ok: true`, gateway transport
`MCP Streamable HTTP` and endpoint `/mcp/gateway`.

> Use `http://localhost:3000` for the dashboard, not `127.0.0.1:3000`. The session
> cookie is scoped to the host used at login and the seeded CORS origins include both,
> but the documented UI URL is `localhost`.

## 4. Start the frontend

In PowerShell window 2:

```powershell
cd E:\MCPGuard\frontend
npm run dev
```

Open <http://localhost:3000/login>, then sign in with the generated administrator
credentials.

Other endpoints:

- Swagger UI: <http://127.0.0.1:8000/docs>
- ReDoc: <http://127.0.0.1:8000/redoc>
- OpenAPI JSON: <http://127.0.0.1:8000/openapi.json>
- MCP gateway: `http://127.0.0.1:8000/mcp/gateway`

## 5. Expose the bundled research MCP server

The lab server is a real MCP stdio server that provides nine synthetic tools. It is
not automatically registered.

1. Sign in and open **MCP Servers**.
2. Select **Register server**.
3. Choose transport **stdio**.
4. Select `research_lab_server.py` from the allowlisted entrypoint list.
5. Register. The new server is `pending`, untrusted and disabled.
6. Open the server and select **Test connection**. This performs real MCP
   initialization and tool discovery and stores the negotiated protocol version.
7. Approve the tool baselines. Approval computes canonical SHA-256 fingerprints,
   marks the server trusted and enables the approved tools.
8. Enable the server. The server list should show nine approved tools and `exposed`.
9. Open **Tool Permissions** to review role/client ACLs, argument restrictions,
   rate limits and approval requirements.

The gateway then advertises namespaced tools:
`mcpguard-research-lab__secure_search`, `...__get_weather`, `...__read_file`, and so
on. The namespace is `<server-slug>__<upstream-tool-name>`.

### Connect an MCP client

Use the demo key from `.env`, or create a new client under **Settings → MCP clients**.
The plaintext key is shown once and stored only as a SHA-256 hash.

```python
import asyncio
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

async def main():
    async with streamablehttp_client(
        "http://127.0.0.1:8000/mcp/gateway",
        headers={"Authorization": "Bearer mcp_your_key_here"},
    ) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            print(await session.list_tools())
            result = await session.call_tool(
                "mcpguard-research-lab__secure_search",
                {"query": "baseline", "limit": 3},
            )
            print(result.content)

asyncio.run(main())
```

The scripted equivalent is `scripts/verify_gateway.py`; it exercises allowed calls,
denials, approvals, redaction and session binding.

## 6. Run the verification suites

Backend tests create their own SQLite database and local identities; no `.env` values
are used. Stop nothing — the tests run their own uvicorn server on a free port.

```powershell
cd E:\MCPGuard
$env:PYTHONPATH = "E:\MCPGuard\backend"
.venv\Scripts\python.exe -m pytest backend\tests -q
```

The real MCP gateway suite expects the backend on `127.0.0.1:8000`, the lab server
trusted/enabled, and `ADMIN_*` + `DEMO_CLIENT_KEY` in `.env`:

```powershell
.venv\Scripts\python.exe scripts\verify_gateway.py
```

Frontend quality gates:

```powershell
npm --prefix frontend run lint
npm --prefix frontend run build
```

## Unix / macOS variant

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements-dev.txt
npm --prefix frontend ci
cp .env.example .env
```

There is no Unix env generator in this repository. Edit `.env` and replace every
placeholder with strong values (for example `openssl rand -base64 48`). Then:

```bash
cd backend
PYTHONPATH="$PWD" ../.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```bash
cd frontend
npm run dev
```

## Migrations and explicit seeding

Local `AUTO_BOOTSTRAP=true` is convenient but not the production path. For an
existing database or production deployment:

```powershell
cd E:\MCPGuard
$env:PYTHONPATH = "E:\MCPGuard\backend"
$env:DATABASE_URL = "postgresql+asyncpg://user:password@host:5432/mcpguard"
.venv\Scripts\python.exe -m alembic -c backend\alembic.ini upgrade head
.venv\Scripts\python.exe scripts\seed_database.py
```

`scripts/seed_database.py` is idempotent: it inserts missing reference rows and leaves
existing data intact. Use `--check` to print counts without writing. Alembic resolves
the URL from `ALEMBIC_DATABASE_URL`, then `alembic.ini`, then the application
`DATABASE_URL`.

## Operational maintenance

```powershell
.venv\Scripts\python.exe scripts\maintenance.py status
.venv\Scripts\python.exe scripts\maintenance.py retention            # dry run
.venv\Scripts\python.exe scripts\maintenance.py retention --apply    # destructive
.venv\Scripts\python.exe scripts\maintenance.py dataset --output exports\corpus.json
.venv\Scripts\python.exe scripts\maintenance.py benchmark --iterations 8
```

Back up the database before `retention --apply`. Retention deletes only the three
configured classes (audit logs, request events, lab results), nulls optional event
references and writes a `maintenance.retention` audit record.

## Common problems

| Symptom | Cause / fix |
| --- | --- |
| `JWT_SECRET is not configured` | Run `scripts\generate_env.ps1` from the repository root and start the backend with the root `.env` present. |
| `Address already in use` on 8000 | Stop the old backend: `Get-NetTCPConnection -LocalPort 8000 -State Listen \| Select-Object OwningProcess`, then `Stop-Process -Id <pid>`. |
| Dashboard says API unreachable | Backend is not on `BACKEND_URL` (default `http://127.0.0.1:8000`) or the server-side variable is wrong. |
| Login loop / cookie not stored | Use `http://localhost:3000`. If serving production over HTTPS, ensure `NODE_ENV=production` so the cookie is `Secure`, and serve over HTTPS. |
| WebSocket disconnects immediately | Tickets are single-use and short-lived; refresh the page. Confirm `NEXT_PUBLIC_WS_URL` points at the backend and its origin is in `CORS_ORIGINS`. |
| Entry point list is empty | The backend user cannot read `ALLOWED_SERVER_ROOT`, or the file is not a `.py` file under that root. |
| HTTP upstream rejected | Add its exact hostname to `ALLOWED_HTTP_SERVER_HOSTS`. Credentials in URLs and private/link-local IP literals are rejected. |
| `No module named app` | Set `PYTHONPATH` to the absolute `backend` directory before running uvicorn, scripts or Alembic. |
| SQLite database looks empty | Relative URLs resolve against `backend/`, not your shell's current directory. The default file is `backend/mcpguard.db`. |
| Docker build / Compose | Both images build in GitHub Actions CI, but Docker was not installed locally. See [DEPLOYMENT.md](DEPLOYMENT.md) and validate the Compose stack in your environment. |

## Next steps

- [API.md](API.md) for the REST, MCP and WebSocket contracts.
- [VERIFICATION.md](VERIFICATION.md) for the complete verification record.
- [DEPLOYMENT.md](DEPLOYMENT.md) for PostgreSQL, Supabase, Docker and hardening.
