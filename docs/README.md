# MCPGuard documentation

MCPGuard is a security gateway and research platform for the Model Context Protocol.
These documents describe the system as implemented in this repository.

| Document | Read it for |
| --- | --- |
| [SETUP.md](SETUP.md) | Prerequisites, Windows PowerShell and Unix setup, first run, migrations, troubleshooting. |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, trust boundaries, request lifecycle, data model and design decisions. |
| [API.md](API.md) | Dashboard REST API, MCP gateway protocol, WebSocket, auth, pagination and exports. |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, adversaries, threats, mitigations and residual risk. |
| [RESEARCH.md](RESEARCH.md) | Detection rules, labelled corpus, metrics, benchmark and reproducibility. |
| [VERIFICATION.md](VERIFICATION.md) | Test suites and the end-to-end evidence captured for this release. |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Docker Compose, PostgreSQL/Supabase, migrations, hardening and operations. |
| [SECURITY.md](SECURITY.md) | Security invariants, secret handling and vulnerability reporting. |
| [LIMITATIONS.md](LIMITATIONS.md) | Known scope limits and what the project deliberately does not claim. |

**Data-origin rule:** live operational pages show database-backed evidence produced by
real MCP traffic and real administrative actions. Security Lab and Research Analytics
show labelled synthetic data (`security_lab`). Lab execution is isolated and never
creates live events or WebSocket broadcasts.
