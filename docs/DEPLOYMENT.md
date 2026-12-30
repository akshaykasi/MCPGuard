# Deployment and operations

This guide covers running MCPGuard beyond a developer workstation: Docker Compose,
managed PostgreSQL/Supabase, reverse proxy and TLS, migrations, backups, retention
and upgrade procedures. It documents the repository as implemented, including the
parts that were **not executed** in the original environment.

> **Verification status:** Docker was not installed in the environment where this
> release was built. Both `backend/Dockerfile` and `frontend/Dockerfile` build
> successfully in GitHub Actions CI (run #2, build-only, not pushed), but the
> Dockerfiles and Compose topology were **not run** locally and the Compose stack
> was not started. PostgreSQL/Supabase were not exercised at runtime; the schema
> and URL handling were reviewed and the Alembic migration was verified on
> SQLite. Treat Compose/runtime and managed-database deployment as gates that
> must be validated in your own staging environment before production.

## 1. Deployment topology

MCPGuard has three processes:

| Component | Role | State |
| --- | --- | --- |
| Next.js frontend | Dashboard, login cookie, server-side API proxy, browser WebSocket client | Stateless (build-time public URLs) |
| FastAPI backend | Dashboard REST API, MCP Streamable HTTP gateway, WebSocket, policy/detection engine | In-process sessions, rate counters and WebSocket hub |
| PostgreSQL | Durable configuration, evidence, audit and lab data | Persistent volume or managed service |

The browser only needs to reach the frontend for REST calls; Next proxies them to
the backend using the server-side `BACKEND_URL`. The browser connects **directly**
to the backend for `/ws/security-events`, so that endpoint must be reachable over
HTTPS/WSS through the reverse proxy. MCP clients connect directly to
`/mcp/gateway`.

```text
Browser ── HTTPS ──▶ dashboard host ──▶ Next.js :3000 ──▶ backend :8000
   │                                                        │
   └── WSS ──────────▶ api host ────────────────────────────┤
                                                            │
MCP client ── HTTPS ─▶ api host /mcp/gateway ───────────────┤
                                                            ▼
                                                       PostgreSQL
```

A two-hostname layout is the least surprising:

- `https://mcpguard.example.com` — dashboard/frontend.
- `https://api.mcpguard.example.com` — REST API, MCP gateway and WebSocket.

A single hostname with path-based routing is possible, but Next owns `/api/auth/*`
and `/api/proxy/*`, while FastAPI also keeps a hidden legacy `/api` alias, so path
separation must be planned carefully. The examples below use two hostnames.

## 2. Configuration and secrets

Start from `.env.example`, or generate local values with
`scripts\generate_env.ps1`, then replace development values. The backend reads the
repository-root `.env`; Compose also reads it for interpolation.

### Required for a production start

| Variable | Requirement |
| --- | --- |
| `ENVIRONMENT` | `production`. Compose sets this explicitly. |
| `JWT_SECRET` | At least 32 random characters. Rotating it invalidates all dashboard sessions and WebSocket tickets. |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | Initial administrator. `ADMIN_PASSWORD` is required by production startup validation, even after the user exists. Changing it later does **not** change the stored password; use the dashboard/API. |
| `DATABASE_URL` | `postgresql+asyncpg://...` for production. SQLite is for local development. |
| `AUTO_BOOTSTRAP` | `false` in production. Use Alembic. |
| `CORS_ORIGINS` | Exact dashboard origin(s), e.g. `https://mcpguard.example.com`. Used by CORS and the WebSocket origin check. |

### Compose-specific

| Variable | Requirement |
| --- | --- |
| `POSTGRES_PASSWORD` | Required by Compose. Use a URL-safe value (letters, digits, `-`, `_`) because it is interpolated into a database URL. |
| `BACKEND_PORT` / `FRONTEND_PORT` | Optional host ports; defaults `8000`/`3000`. |
| `NEXT_PUBLIC_BACKEND_URL` | Public API origin baked into the frontend at build time. Used for docs links and settings display. |
| `NEXT_PUBLIC_WS_URL` | Public WSS/WS origin baked into the frontend at build time. The browser appends `/ws/security-events`. |
| `ALLOWED_HTTP_SERVER_HOSTS` | Comma-separated upstream hostnames. Empty denies all HTTP upstreams. |
| `ALLOWED_SERVER_ROOT` | Compose sets `/app/mcp_servers`. Keep stdio entrypoints inside it. |
| `DEMO_CLIENT_KEY` | Optional. Do **not** seed a demo key in production. Remove it before the first production seed, or deactivate the client immediately. |

`NEXT_PUBLIC_*` values are compiled into the frontend bundle. Changing them
requires rebuilding the frontend image, not just restarting it. `BACKEND_URL` is
read at runtime by the Next server and should stay `http://backend:8000` inside
Compose.

### Secret handling

- Never commit `.env`; it is git-ignored. Keep a copy in a secret manager.
- Compose reads secrets from the environment/`.env`; it does not use Docker
  secrets. In an orchestrator, inject them as secret environment variables and
  restrict access to the compose project and host filesystem.
- Generate the JWT secret and passwords with a cryptographic RNG
  (`scripts\generate_env.ps1`, `openssl rand -base64 48`, or your secret manager).
- Do not reuse the development admin password, demo MCP key or database password.
- The backend image runs as a non-root user and `no-new-privileges` is set on all
  Compose services. The frontend image also runs as a non-root user.

## 3. Docker Compose walkthrough

### Prerequisites

- Docker Engine 24+ with Compose v2.
- A host with enough disk for the PostgreSQL volume, images and backups.
- DNS names and TLS certificates for the dashboard and API hosts.
- Outbound network access only to explicitly allowlisted upstream MCP HTTP hosts.
  Stdio upstreams need no network.

### Prepare the environment

```powershell
cd E:\MCPGuard
Copy-Item .env.example .env
# Edit .env. At minimum set:
#   JWT_SECRET, ADMIN_PASSWORD, POSTGRES_PASSWORD
#   CORS_ORIGINS, NEXT_PUBLIC_BACKEND_URL, NEXT_PUBLIC_WS_URL
# Remove or blank DEMO_CLIENT_KEY for production.
```

If you generated a development `.env` first, it uses SQLite and
`AUTO_BOOTSTRAP=true`. Compose overrides the backend to PostgreSQL,
`AUTO_BOOTSTRAP=false`, `RUN_MIGRATIONS=true` and `SEED_ON_START=true`, but you
must still add `POSTGRES_PASSWORD` and the public URL values.

Example production values (replace every host and secret):

```dotenv
ENVIRONMENT=production
DATABASE_URL=postgresql+asyncpg://mcpguard:REPLACE_URL_SAFE_PASSWORD@db:5432/mcpguard
AUTO_BOOTSTRAP=false

JWT_SECRET=REPLACE_WITH_AT_LEAST_32_RANDOM_CHARACTERS
ADMIN_EMAIL=admin@mcpguard.dev
ADMIN_PASSWORD=REPLACE_WITH_A_LONG_UNIQUE_PASSWORD

POSTGRES_PASSWORD=REPLACE_URL_SAFE_PASSWORD
CORS_ORIGINS=https://mcpguard.example.com
NEXT_PUBLIC_BACKEND_URL=https://api.mcpguard.example.com
NEXT_PUBLIC_WS_URL=wss://api.mcpguard.example.com
ALLOWED_HTTP_SERVER_HOSTS=
DEMO_CLIENT_KEY=
```

The Compose file constructs `DATABASE_URL` for its bundled database from
`POSTGRES_PASSWORD`. The `DATABASE_URL` value above is what the backend receives;
keep the password component identical. If the password contains URL-reserved
characters, percent-encode it consistently or choose a URL-safe password.

### Build and start

```powershell
docker compose config          # validates interpolation and required values
docker compose build
docker compose up -d
docker compose ps
docker compose logs -f backend
```

On first start the backend entrypoint runs `alembic upgrade head` and then
`scripts/seed_database.py`. Seeding is idempotent and creates roles, rules,
policies, settings, the 28-case lab corpus, the administrator and the optional
demo client. It does **not** create request events, threats, alerts or lab
results.

The backend image copies the committed semantic classifier (`models/`) and the
benchmark dataset (`evaluation/datasets/`) so the semantic layer, Evaluation Lab
and health summaries have their runtime assets in-container. Runtime
`models/behavior/` artifacts, the committed benchmark reports under
`evaluation/results/` (not read by the running app) and frontend `.env*` files
are excluded from the build context; per-client behavior artifacts are created at
runtime under `/app/models/behavior` (owned by the non-root `mcpguard` user). The
container health check probes the canonical `/api/v1/health` endpoint. This asset
layout was reviewed statically only; the image has not been built in this
environment.

Health checks:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health
docker compose ps
```

Expected backend health: `status: ok`, `database.ok: true`, transport
`MCP Streamable HTTP`, endpoint `/mcp/gateway`. The frontend health check requests
`/login` and expects HTTP 200.

Stop without deleting data:

```powershell
docker compose down
```

Do not use `down -v` unless you intend to delete the PostgreSQL volume.

### First-run configuration

1. Sign in over HTTPS at the dashboard host.
2. Register the bundled research server (`stdio`,
   `research_lab_server.py`), test the connection, approve the baseline (which also
   marks the server trusted) and enable it. See [SETUP.md](SETUP.md).
3. Remove or deactivate the demo MCP client if it was seeded.
4. Review **Settings** for risk weights, thresholds, rate limits and retention.
5. Review **Policies** and **Tool Permissions** before exposing real upstreams.
6. Restrict `ALLOWED_HTTP_SERVER_HOSTS`; do not leave a wildcard (the validator
   only accepts exact hostnames, but an over-broad allowlist is still a risk).
7. Configure backups and retention before handling real traffic.

## 4. Reverse proxy, TLS and cookies

The containers serve plain HTTP. Terminate TLS at a reverse proxy (Nginx, Caddy,
Traefik or a cloud load balancer) and expose only 443 publicly. The frontend sets
the session cookie with `Secure` when `NODE_ENV=production`; login over plain HTTP
on a remote host will appear to succeed but the browser will not store or send the
cookie. Use HTTPS.

### Nginx example

Put the `map` in the `http` block and adapt certificate paths.

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl http2;
    server_name mcpguard.example.com;

    ssl_certificate     /etc/letsencrypt/live/mcpguard.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/mcpguard.example.com/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

server {
    listen 443 ssl http2;
    server_name api.mcpguard.example.com;

    ssl_certificate     /etc/letsencrypt/live/api.mcpguard.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/api.mcpguard.example.com/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    client_max_body_size 2m;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }
}
```

`proxy_buffering off` matters for MCP SSE responses and WebSocket upgrades.
Streamable HTTP uses normal POST responses and SSE; do not enable response
compression that buffers streams. Some proxies also need `proxy_request_buffering
off` for long-lived requests.

### Cookies, CORS and WebSocket

- `CORS_ORIGINS` must contain the exact dashboard origin. The WebSocket handler
  rejects other origins with close code `4403`.
- The session cookie is HttpOnly, `SameSite=Lax`, `Secure` in production, scoped
  to `/`. The frontend login route sets it; browser JavaScript cannot read it.
- `NEXT_PUBLIC_WS_URL` must use `wss://` when the dashboard is served over HTTPS;
  browsers block mixed-content `ws://` connections.
- If the dashboard and API share a hostname through a proxy, make sure
  `/ws/security-events` and `/mcp/gateway` route to the backend and that the
  origin remains in `CORS_ORIGINS`.

### Security headers

The backend sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer` and a restrictive `Permissions-Policy`. The app does
not set HSTS or a Content-Security-Policy. Add HSTS at the proxy after verifying
TLS. Add a CSP appropriate to your Next.js build and test it in report-only mode
first; a strict policy can break Next's inline bootstrap scripts. Do not assume a
generic CSP is safe without testing.

## 5. PostgreSQL and Supabase

### Connection URL

Use SQLAlchemy's asyncpg driver:

```dotenv
DATABASE_URL=postgresql+asyncpg://user:password@host:5432/database
```

- Percent-encode reserved characters in the password if it is not URL-safe.
- Keep `pool_pre_ping` behavior enabled (the app sets it).
- The app creates an async engine; Alembic uses the same URL resolution order:
  `ALEMBIC_DATABASE_URL`, then `alembic.ini`, then `DATABASE_URL`.
- The database user needs DDL privileges for migrations (`CREATE`, `ALTER`,
  indexes, constraints) and normal DML privileges at runtime.

### Supabase

Use the connection string from the Supabase project dashboard. For this release:

- Prefer a **direct connection** or the **session pooler** (port `5432`).
- The **transaction pooler** (port `6543`) may not preserve asyncpg prepared
  statements across transactions. It is not validated with this application; use
  session mode unless you have tested the pooler behavior.
- Enable TLS. If the provider does not include it in the URL, asyncpg accepts
  `?sslmode=require` in the DSN. Match the provider's certificate instructions;
  do not disable verification in production.
- Supabase may require IPv4 add-ons or the pooler on networks without IPv6.
- Apply migrations from a trusted network. Run them once, not concurrently from
  multiple replicas.
- Do not share one schema with another application. Use a dedicated database or
  schema and restrict network access.

The provided `docker-compose.yml` is wired to its own PostgreSQL service and builds
`DATABASE_URL` from `POSTGRES_PASSWORD`. To use Supabase, use the manual backend
deployment path below, or maintain a deliberate Compose override that replaces
`DATABASE_URL` and removes the bundled `db` dependency. Do not run migrations
against one database and point the app at another.

### Schema and seed sequence

For any new PostgreSQL/Supabase database:

```powershell
cd E:\MCPGuard
$env:PYTHONPATH = "E:\MCPGuard\backend"
$env:DATABASE_URL = "postgresql+asyncpg://user:password@host:5432/mcpguard"

# 1. Apply schema
.venv\Scripts\python.exe -m alembic -c backend\alembic.ini upgrade head

# 2. Seed reference data (idempotent)
.venv\Scripts\python.exe scripts\seed_database.py

# 3. Read-only posture check
.venv\Scripts\python.exe scripts\seed_database.py --check
.venv\Scripts\python.exe scripts\maintenance.py status
```

Then start the backend with `AUTO_BOOTSTRAP=false`. The Compose entrypoint does the
same steps automatically (`RUN_MIGRATIONS=true`, `SEED_ON_START=true`).

After the first successful bootstrap you may set `SEED_ON_START=false` to avoid
re-seeding on every restart. Seeding is idempotent, so leaving it on is not
destructive, but explicit release-time seeding is easier to audit.

## 6. Manual deployment without Docker

This is the path to use for a managed database or a host without Docker.

### Backend

```powershell
cd E:\MCPGuard
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
$env:PYTHONPATH = "E:\MCPGuard\backend"
# Set production environment variables in the process/service environment.
.venv\Scripts\python.exe -m alembic -c backend\alembic.ini upgrade head
.venv\Scripts\python.exe scripts\seed_database.py
.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level info
```

Run **one** uvicorn process with one worker. The MCP session manager, rate
limiter, WebSocket hub and WebSocket-ticket replay set are in-process. Do not add
`--workers` or run multiple replicas behind a load balancer in this release.

Put the backend behind the API reverse proxy and keep port 8000 bound to loopback
or a private network. Use a process supervisor or service manager to restart on
failure; no Windows service definition is bundled.

### Frontend

Build once with the public URLs, then run the standalone server:

```powershell
cd E:\MCPGuard\frontend
$env:NEXT_PUBLIC_BACKEND_URL = "https://api.mcpguard.example.com"
$env:NEXT_PUBLIC_WS_URL = "wss://api.mcpguard.example.com"
npm ci
npm run build

# The standalone bundle expects static assets alongside server.js.
Copy-Item -Recurse .next\static .next\standalone\.next\static
Copy-Item -Recurse public .next\standalone\public

$env:NODE_ENV = "production"
$env:BACKEND_URL = "http://127.0.0.1:8000"
$env:PORT = "3000"
$env:HOSTNAME = "127.0.0.1"
node .next\standalone\server.js
```

`BACKEND_URL` is runtime; `NEXT_PUBLIC_*` are build-time. Rebuild if the public
origins change. The standalone server does not include `.next/static` or `public`
by itself; the copy step mirrors the Dockerfile.

## 7. Health, monitoring and logs

| Signal | How to check |
| --- | --- |
| Backend liveness + DB | `GET /api/v1/health`; returns `503` with `database.ok: false` when the DB check fails. |
| Container health | `docker compose ps`; backend uses a Python HTTP health check, frontend requests `/login`. |
| Gateway auth boundary | An unauthenticated `POST /mcp/gateway` should return `401`, not a tool response. |
| Frontend | Dashboard loads over HTTPS and `/api/proxy/health` returns the backend health body. |
| Audit trail | **Audit Logs** and `GET /api/v1/audit-logs`; exports are audited. |
| Alerts | **Threat Intelligence** / alerts summary; auth-failure bursts create alerts. |

Logs go to stdout/stderr and are collected by Docker or the process supervisor.
The container starts uvicorn with `--no-access-log`; enable proxy access logs for
request-level visibility. There is no Prometheus endpoint, tracing or built-in
alert delivery in this release. Monitor disk usage for PostgreSQL and backups.

Keep host clocks synchronized (NTP). JWT expiry, approval TTLs, rate windows and
retention cutoffs depend on correct time.

## 8. Backups

### PostgreSQL (Compose)

Take a custom-format dump from inside the database container, then copy it out.
This avoids PowerShell text redirection corrupting binary output.

```powershell
New-Item -ItemType Directory -Force backups | Out-Null
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
docker compose exec -T db pg_dump -U mcpguard -d mcpguard -Fc -f /tmp/mcpguard.dump
docker compose cp db:/tmp/mcpguard.dump ".\backups\mcpguard-$stamp.dump"
```

Restore into a stopped application:

```powershell
docker compose stop backend frontend
docker compose cp ".\backups\mcpguard-YYYYMMDD-HHMMSS.dump" db:/tmp/restore.dump
docker compose exec -T db pg_restore -U mcpguard -d mcpguard --clean --if-exists /tmp/restore.dump
docker compose start backend frontend
```

Test the restore on a disposable database before relying on it. Also back up the
secrets store (`.env` or your secret manager) separately; the database does not
contain the JWT secret or admin bootstrap password.

### SQLite (local only)

Stop the backend, then copy `backend\mcpguard.db` and any `-wal`/`-shm` files.
Do not copy a live WAL database while writes are in progress. SQLite is not the
recommended production store.

### Retention

Retention is configured in **Settings** (`retention` key) and applied by the
maintenance script. Always dry-run and back up first.

```powershell
docker compose exec -T backend python /app/scripts/maintenance.py status
docker compose exec -T backend python /app/scripts/maintenance.py retention
docker compose exec -T backend python /app/scripts/maintenance.py retention --apply
```

Retention deletes only audit logs, request events and Security Lab results older
than the configured windows. It preserves threats and approvals, clears optional
links to removed events and writes a `maintenance.retention` audit record. There
is no built-in scheduler; use cron, Task Scheduler or your orchestrator to run the
dry run/apply on a schedule and monitor its output.

Dataset and benchmark exports require a reachable API and the configured
administrator credentials:

```powershell
docker compose exec -T backend python /app/scripts/maintenance.py dataset --output /tmp/corpus.json
docker compose exec -T backend python /app/scripts/maintenance.py benchmark --base-url http://127.0.0.1:8000 --iterations 8
docker compose cp backend:/tmp/corpus.json .\exports\corpus.json
```

## 9. Upgrades and rollback

1. Read the diff and release notes; note schema migrations.
2. Back up the database and secrets.
3. Build new images; keep the previous image tags available.
4. Apply migrations once (the entrypoint does this on start). If a migration
   fails, the container should not serve traffic; inspect logs before retrying.
5. Start the new containers and check `/api/v1/health`, login, WebSocket and one MCP
   call.
6. Keep the old images until verification completes.

Alembic downgrades are not part of the verified path. For rollback, restore the
pre-upgrade backup and the previous image rather than assuming a migration is
reversible. Never run old application code against a partially migrated schema.

## 10. Scaling constraints

This release supports **one backend process**. The following state is in-process:

- MCP Streamable HTTP sessions and the session-owner map;
- sliding-window rate limits, blocked-burst counters and auth-failure throttles;
- the WebSocket subscriber hub;
- the single-use WebSocket-ticket replay set;
- the gateway MCP server/session manager.

Approvals, users, policies, baselines and evidence are in the database, but that
does not make the rest of the process stateless. Before horizontal scaling you
would need shared session routing/stickiness, a shared rate limiter and pub/sub
(for example Redis), and a shared ticket store, then load and failure testing.
None of that is implemented or verified here. The frontend can be replicated
behind a load balancer because it is stateless apart from the cookie, which is
signed by the backend.

## 11. Security hardening checklist

- [ ] `ENVIRONMENT=production`, `DEBUG=false`, `AUTO_BOOTSTRAP=false`.
- [ ] Unique `JWT_SECRET` (32+ random characters), admin password and database
      password; no development values.
- [ ] `DEMO_CLIENT_KEY` blank and any seeded demo client deactivated.
- [ ] `CORS_ORIGINS` lists only the real dashboard origin; no wildcard.
- [ ] TLS everywhere; Secure cookies; HSTS verified; CSP tested.
- [ ] Postgres and port 8000 not exposed publicly; only the reverse proxy is.
- [ ] `ALLOWED_SERVER_ROOT` contains only reviewed MCP entrypoints; run as a
      dedicated OS user.
- [ ] `ALLOWED_HTTP_SERVER_HOSTS` is an exact, minimal allowlist; egress filtering
      is in place.
- [ ] One backend process; no multiple workers/replicas.
- [ ] Backups scheduled and restore-tested; retention scheduled and monitored.
- [ ] Admin account protected; unused users/clients deactivated; keys rotated.
- [ ] Audit logs reviewed; auth-failure alerts monitored.
- [ ] Dependencies and images scanned; images pinned by digest for release.
- [ ] Proxy body size and timeouts set; SSE buffering disabled.

See [SECURITY.md](SECURITY.md) for the credential model and reporting process, and
[LIMITATIONS.md](LIMITATIONS.md) for what this release does not protect against.

## 12. Troubleshooting

| Symptom | Likely cause / action |
| --- | --- |
| `JWT_SECRET is not configured` | Missing `.env` or container environment. Generate/set a 32+ character value. |
| Production refuses to start | `ADMIN_PASSWORD` is empty or `change-me`; set a strong value. |
| Login appears to succeed but redirects back | Cookie is `Secure` and the site is on plain HTTP. Serve over HTTPS. |
| WebSocket closes with 4403 | Dashboard origin is not in `CORS_ORIGINS`. Add the exact `https://` origin and restart the backend. |
| WebSocket closes with 4401 | Missing/expired/reused ticket; refresh the page and confirm clocks. |
| Browser blocks WebSocket | HTTPS page with `ws://` URL. Set `NEXT_PUBLIC_WS_URL` to `wss://` and rebuild the frontend. |
| MCP client gets 401 | Key must start with `mcp_`, be active, and be sent on every request. Rotating/deactivating invalidates it. |
| MCP client gets 403 | A session ID is being reused with a different key, or a tool ACL/policy denied the call. |
| API unreachable in dashboard | `BACKEND_URL` is wrong for the Next container, or backend is down; the proxy returns 503. |
| Database authentication fails | URL-encode the password, check `sslmode`, and avoid transaction-pooler prepared-statement issues. |
| Migration tries to create existing tables | Do not mix `AUTO_BOOTSTRAP=true` with a migrated database. Set it false and manage schema with Alembic. |
| Admin password change in `.env` has no effect | Seeding only creates an absent user. Change the password via the dashboard/API or create a new admin. |
| Demo client still works after removing the env var | Removing the key does not delete the seeded client. Deactivate it in **Settings → MCP clients**. |
| Frontend shows old API/WS host after changing `.env` | `NEXT_PUBLIC_*` are build-time. Rebuild the frontend image. |
| Compose stack not run | Both images build in CI, but Docker was unavailable locally for Compose; validate the stack in staging. |

## 13. Deployment acceptance checklist

- [ ] `docker compose config` succeeds with production secrets.
- [ ] Images build and containers become healthy.
- [ ] `/api/v1/health` reports database `ok` and gateway counts.
- [ ] HTTPS login works; the cookie is HttpOnly/Secure/SameSite=Lax.
- [ ] WebSocket connects through the proxy and receives a `connected` frame.
- [ ] The research lab server can be registered, discovered, baseline-approved,
      trusted and enabled.
- [ ] An allowed MCP call succeeds through `/mcp/gateway`; an unauthenticated call
      returns 401; a viewer mutating call is blocked.
- [ ] An approval is created, approved once, executed once and cannot be replayed.
- [ ] Audit export works and records the export action.
- [ ] Security Lab full run completes and shows `security_lab` origin.
- [ ] Backup restore has been tested on a disposable database.
- [ ] Retention dry run matches the configured windows.
