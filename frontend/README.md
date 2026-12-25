# MCPGuard frontend

Next.js App Router dashboard for MCPGuard. It authenticates against the FastAPI backend
through Next.js route handlers and never calls the backend from the browser with a
privileged credential.

Repository-level documentation:

- [README](../README.md) — project overview, features and quick start
- [SETUP](../docs/SETUP.md) — full local setup and troubleshooting
- [ARCHITECTURE](../docs/ARCHITECTURE.md) — components and request lifecycle
- [API](../docs/API.md) — REST, MCP and WebSocket reference

## Commands

```powershell
npm ci
npm run dev
npm run lint
npm run build
```

The backend must be running at `http://127.0.0.1:8000` for the dashboard to load data.
Open the dashboard at `http://localhost:3000`. Production builds use Next.js
`output: "standalone"`; see [DEPLOYMENT](../docs/DEPLOYMENT.md).
