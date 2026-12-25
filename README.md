# MCPGuard

**An intelligent security gateway for the Model Context Protocol (MCP).**

MCPGuard is a research-oriented, full-stack security platform that sits between MCP
clients and upstream MCP servers. It authenticates clients, evaluates every tool call
against a zero-trust registry and a deny-overrides policy engine, inspects arguments
and tool output, requires single-use human approval for sensitive actions, and records
sanitized evidence for investigation and research.

The gateway is a real MCP endpoint: it uses the official MCP Python SDK and
standards-compatible **Streamable HTTP** with stateful JSON-RPC sessions. It can proxy
local **stdio** MCP servers and explicitly allowlisted **Streamable HTTP** upstreams.
No traffic, threat, or research result in the dashboard is fabricated by the API.

---

## What is real, and what is synthetic

| Area | Data origin | Meaning |
| --- | --- | --- |
| Live Traffic, Threats, Audit Logs, Approvals | `live` | Produced by actual MCP calls through `/mcp/gateway` and real administrative actions. |
| MCP Servers / Tool Permissions | `live` | Real MCP discovery, negotiated protocols, SHA-256 baselines and ACL changes. |
| Security Lab | `security_lab` | A labelled synthetic corpus executed in an isolated in-memory registry. Lab runs never create live traffic or broadcast live events. |
| Research Analytics | `security_lab` | Metrics computed from stored Security Lab runs over the bundled corpus. |
| Dashboard users, clients, roles, policies, settings | Real configuration | Created and persisted by the application; seeded defaults contain no traffic. |

The UI and API label synthetic evidence. A missing dataset is shown as empty rather
than filled with sample events.

---

## Capabilities

- **Registry and integrity**
  - Register stdio entrypoints from an allowlisted root or allowlisted HTTP hosts.
  - Test connections with real MCP `initialize` + `tools/list`.
  - Approve SHA-256 baselines over canonical tool metadata and explicitly enable servers.
  - Detect added, removed, or changed tool metadata and disable affected tools.
- **Authentication and authorization**
  - Dashboard users with bcrypt passwords, JWT sessions and four RBAC roles.
  - MCP client API keys (`mcp_...`) hashed with SHA-256; the plaintext key is shown once.
  - Credential-to-session binding: an MCP session ID cannot be reused by another key.
  - Default-deny tool ACLs by role and client identity.
- **Enforcement**
  - Deny-overrides policy engine: `block`, `require_approval`, `monitor`, `allow`.
  - Eight policy types including tool denylist/allowlist, server restriction,
    role permissions, argument patterns, sensitive operations, rate limits and data access.
  - Tool argument restrictions: forbidden regex, denied field names, length and path confinement.
  - Sliding-window client/tool rate limits and blocked-burst detection.
  - Exact-argument, single-use, expiring human approvals.
  - JSON Schema validation before forwarding.
- **Inspection**
  - Prompt-injection, suspicious-argument, secret/PII and tool-integrity detectors.
  - Hidden Unicode, HTML entity, normalization and bounded Base64 inspection.
  - Response inspection before content reaches the MCP client.
  - Deterministic secret masking and PII redaction for logs, responses and exports.
  - Explainable weighted risk breakdown with explicit policy overrides.
- **Operations**
  - Persisted sanitized request events, aggregated threats, alerts and immutable audit logs.
  - Live WebSocket updates with single-use tickets.
  - CSV/JSON exports, retention tooling, OpenAPI at `/docs` and `/openapi.json`.
  - SQLite local mode, PostgreSQL/Supabase via async SQLAlchemy, Alembic migrations.
  - Dockerfiles and Compose topology for PostgreSQL + backend + frontend.

---

## Architecture

```text
┌──────────────────┐    HTTPS / cookie     ┌────────────────────────────┐
│ Next.js dashboard│ ────────────────────▶ │ /api/*  FastAPI + JWT RBAC │
│ React 19 / App   │ ◀──── WebSocket ───── │ /ws/security-events        │
│ Router           │   one-time ticket     │                            │
└──────────────────┘                       │  ┌──────────────────────┐  │
                                           │  │ Security pipeline    │  │
┌──────────────────┐  MCP Streamable HTTP  │  │ auth → ACL → policy  │  │
│ MCP client       │ ────────────────────▶ │  │ → risk → approval    │  │
│ (mcp_ API key)   │ ◀──── JSON-RPC ────── │  │ → forward → inspect  │  │
└──────────────────┘   /mcp/gateway        │  └──────────┬───────────┘  │
                                           │             │ real MCP     │
                                           │  ┌──────────▼───────────┐  │
                                           │  │ Upstream MCP client   │  │
                                           │  │ stdio / HTTP (allow) │  │
                                           │  └──────────┬───────────┘  │
                                           └─────────────┼──────────────┘
                                                         │
                                    ┌────────────────────▼───────────────────┐
                                    │ MCP upstream servers (e.g. research lab)│
                                    └─────────────────────────────────────────┘
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for components, data model and the
full request lifecycle.

---

## Quick start (Windows PowerShell)

**Prerequisites:** Python 3.10+, Node.js 20.9+ (Node 22 recommended), npm, PowerShell 5.1+.

```powershell
cd E:\MCPGuard

# 1. Python environment and dependencies
py -3.10 -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r backend\requirements.txt

# 2. Frontend dependencies
npm --prefix frontend ci

# 3. Generate .env with strong random local secrets
powershell -ExecutionPolicy Bypass -File scripts\generate_env.ps1
```

Start the backend in one PowerShell window:

```powershell
cd E:\MCPGuard\backend
$env:PYTHONPATH = "E:\MCPGuard\backend"
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level warning
```

Start the frontend in a second window:

```powershell
cd E:\MCPGuard\frontend
npm run dev
```

Open **http://localhost:3000** and sign in with the credentials printed by
`scripts\generate_env.ps1`. To print them again:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\show_dev_credentials.ps1
```

- API docs: <http://127.0.0.1:8000/docs>
- OpenAPI: <http://127.0.0.1:8000/openapi.json>
- Health: <http://127.0.0.1:8000/api/health>
- MCP gateway: `http://127.0.0.1:8000/mcp/gateway`

Full setup, PostgreSQL/Supabase, troubleshooting and Unix commands:
[docs/SETUP.md](docs/SETUP.md).

---

## First run: expose the research lab through the gateway

The bundled `mcp_servers/research_lab_server.py` is a real stdio MCP server with
nine deterministic, synthetic tools. It never executes shell commands or accesses the
network.

1. Open **MCP Servers → Register server**.
2. Choose **stdio**, select `research_lab_server.py`, and register. The server starts
   `pending` and disabled.
3. Open the server and run **Test connection**. MCPGuard negotiates the protocol,
   records the server info and discovers nine tools.
4. Approve the tool baselines. Approval computes the SHA-256 baseline and marks the
   server **trusted**; then **enable** the server.
5. Confirm the Tool Permissions page shows nine approved tools with names such as
   `mcpguard-research-lab__secure_search`.

Connect an MCP client with the key in `.env` (`DEMO_CLIENT_KEY`):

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
            tools = await session.list_tools()
            print([tool.name for tool in tools.tools])
            result = await session.call_tool(
                "mcpguard-research-lab__get_weather",
                {"city": "Pune"},
            )
            print(result.content)

asyncio.run(main())
```

Every call is authenticated, evaluated, persisted as a sanitized live event, and
broadcast to connected dashboards.

---

## Dashboard

| Page | Purpose |
| --- | --- |
| **Overview** | Live KPIs, decision mix, risk trend, recent activity and posture. |
| **Live Traffic** | Filterable MCP request evidence, risk breakdown, WebSocket updates. |
| **Threat Intelligence** | Aggregated findings, category/severity summary and triage. |
| **MCP Servers** | Registration, real MCP discovery, baselines, trust and exposure. |
| **Tool Permissions** | Role/client ACLs, argument restrictions, rate limits and approval requirements. |
| **Policies** | Versioned policies, visual editor, production dry-run and precedence. |
| **Security Lab** | Labelled synthetic corpus runs with per-case evidence. |
| **Audit Logs** | Administrative trail, filters and CSV/JSON export. |
| **Research Analytics** | Confusion matrix, per-category metrics, corpus and benchmark exports. |
| **Settings** | Validated risk weights, thresholds, gateway and retention configuration. |

---

## Verification

```powershell
# Backend unit/integration tests
cd E:\MCPGuard
$env:PYTHONPATH = "E:\MCPGuard\backend"
.venv\Scripts\python.exe -m pytest backend\tests -q

# Real MCP gateway suite (backend must be running and the lab server exposed)
.venv\Scripts\python.exe scripts\verify_gateway.py

# Frontend lint and production build
npm --prefix frontend run lint
npm --prefix frontend run build

# Operational posture / retention dry run
.venv\Scripts\python.exe scripts\maintenance.py status
.venv\Scripts\python.exe scripts\maintenance.py retention
```

The MCP suite performs 21 checks against the real gateway, including allowed calls,
RBAC denial, approval consumption, secret redaction, viewer read-only enforcement and
session-credential binding. Expected results and a reproducible check list are in
[docs/VERIFICATION.md](docs/VERIFICATION.md).

---

## Documentation

- [docs/SETUP.md](docs/SETUP.md) — local setup, Windows PowerShell and Unix.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components, data model, request lifecycle.
- [docs/API.md](docs/API.md) — REST, MCP and WebSocket reference.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — trust boundaries, threats and mitigations.
- [docs/RESEARCH.md](docs/RESEARCH.md) — detection methodology, corpus and metrics.
- [docs/BENCHMARK.md](docs/BENCHMARK.md) — MCPBench-Security baselines, methodology and measured results.
- [docs/DATASET_CARD.md](docs/DATASET_CARD.md) — benchmark dataset composition, splits, labels and limitations.
- [evaluation/README.md](evaluation/README.md) — benchmark package, CLI and artifact overview.
- [docs/VERIFICATION.md](docs/VERIFICATION.md) — tests and reproduced end-to-end evidence.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — Docker, PostgreSQL/Supabase, operations.
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md) — explicit scope and residual risks.
- [docs/SECURITY.md](docs/SECURITY.md) — security invariants and reporting.

---

## Security notes

- `.env` is git-ignored. Never commit generated secrets or API keys.
- The local rate limiter and WebSocket hub are single-process. Use a shared backend
  (for example Redis) before running multiple gateway replicas.
- Content detection is heuristic. It prioritizes analyst attention and blocks known
  indicators; it does not prove intent or provide calibrated probabilities.
- Baseline approval detects metadata change, not malicious implementation logic.
- Docker/Compose assets are provided but were not executed in the original
  development environment because Docker was unavailable. Verify them in your target
  environment before production use.

MCPGuard is intended for security research and controlled deployments. Review
[docs/LIMITATIONS.md](docs/LIMITATIONS.md) before relying on it as a sole control.

## License

MIT. See [LICENSE](LICENSE).
