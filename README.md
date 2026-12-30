# MCPGuard

**A research-oriented MCP security gateway with hybrid prompt-injection detection, graph threat intelligence, behavioral analytics, explainable risk scoring and a reproducible security benchmark.**

MCPGuard sits between MCP clients and upstream Model Context Protocol (MCP) servers. It authenticates clients, evaluates every tool call against a zero-trust registry and a deny-overrides policy engine, inspects arguments and tool output, requires single-use human approval for sensitive actions, and records sanitized evidence for investigation and research.

The gateway is a real MCP endpoint: it uses the official MCP Python SDK (`mcp==1.30.0`) and standards-compatible **Streamable HTTP** with stateful JSON-RPC sessions. It can proxy local **stdio** MCP servers and explicitly allowlisted **Streamable HTTP** upstreams. No traffic, threat, evaluation or research result in the dashboard is fabricated by the API.

Repository: <https://github.com/akshaykasi/MCPGuard> · CI: [GitHub Actions](https://github.com/akshaykasi/MCPGuard/actions/workflows/ci.yml) — all six jobs passed in [run #2](https://github.com/akshaykasi/MCPGuard/actions/runs/52688646957) on `cbd81b8`.

---

## What is real, and what is synthetic

| Area | Data origin | Meaning |
| --- | --- | --- |
| Live Traffic, Threats, Audit Logs, Approvals, Incidents | `live` | Produced by actual MCP calls through `/mcp/gateway` and real administrative actions. |
| MCP Servers / Tool Permissions | `live` | Real MCP discovery, negotiated protocols, SHA-256 baselines and ACL changes. |
| Security Lab | `security_lab` | A labelled synthetic corpus executed in an isolated in-memory registry. Lab runs never create live traffic or broadcast live events. |
| Research Analytics | `security_lab` | Metrics computed from stored Security Lab runs over the bundled corpus. |
| Evaluation Lab / MCPBench-Security | `evaluation` | Authored held-out benchmark scenarios evaluated in detached in-memory registries; rows never create live events, threats or alerts. |
| Dashboard users, clients, roles, policies, settings, behavior profiles | Real configuration | Created and persisted by the application; seeded defaults contain no traffic. |

The UI and API label synthetic evidence. Missing datasets are shown as empty rather than filled with sample events. Historical Security Lab results (28 cases) remain separate from MCPBench-Security evaluation results (80 scenarios).

---

## Capabilities

- **Registry and integrity**
  - Register stdio entrypoints from an allowlisted root or allowlisted HTTP hosts.
  - Test connections with real MCP `initialize` + `tools/list`.
  - Approve SHA-256 baselines over canonical tool metadata and explicitly enable servers.
  - Detect added, removed, or changed tool metadata and disable affected tools.
- **Authentication and authorization**
  - Dashboard users with bcrypt passwords, JWT sessions and four RBAC roles (`administrator`, `security_analyst`, `developer`, `viewer`).
  - MCP client API keys (`mcp_...`) hashed with SHA-256; the plaintext key is shown once.
  - Credential-to-session binding: an MCP session ID cannot be reused by another key.
  - Default-deny tool ACLs by role and client identity.
- **Enforcement**
  - Deny-overrides policy engine: `block`, `require_approval`, `monitor`, `allow`.
  - Eight policy types: tool denylist/allowlist, server restriction, role permissions, argument patterns, sensitive operations, rate limits and data access.
  - Tool argument restrictions: forbidden regex, denied field names, length and path confinement.
  - Sliding-window client/tool rate limits and blocked-burst detection.
  - Exact-argument, single-use, expiring human approvals bound to client, server, tool and canonical argument SHA-256.
  - JSON Schema validation before forwarding.
- **Hybrid inspection**
  - Deterministic lexical/structural rules (`DET-*`, `SEN-*`) with normalization, hidden Unicode, HTML entity and bounded Base64 inspection.
  - Local semantic prompt-injection classifier (`semantic-v1.1.0`, TF-IDF + logistic regression, `SEM-001`). It adds evidence and can only recommend approval at high confidence — it never blocks autonomously or acts as the sole authorization control; a missing artifact degrades safely to rules.
  - Response inspection before content reaches the MCP client; deterministic secret/PII redaction for logs, responses and exports.
- **Graph threat intelligence**
  - NetworkX interaction graph over recorded per-client calls; causal rules `GRP-001`..`GRP-004` with traceable node/edge evidence paths (cross-server sensitive read → outbound/destructive call, rapid novel cross-server mutation chain, unusual first-time tools, first-time sensitive resource classes).
  - Graph explorer API and React Flow page; optional explicit Neo4j sync (implemented and unit-tested with a fake driver, **not verified against a live Neo4j server**).
- **Behavioral analytics**
  - Causal 12-feature extraction (trailing windows only) and a hybrid Isolation Forest + directional robust-deviation model (`hybrid_iforest_deviation_v1`, `iforest-v1.1.0`).
  - Per-client baselines trained only on live allowed completed events (minimum 20, 30-day window, automatic training on the 20th eligible event), artifact integrity checks, safe `cold_start` fallback, drift detection.
  - `BEH-001` never blocks autonomously: medium/monitor below 0.85, high/require_approval at ≥ 0.85.
- **Explainable six-factor risk**
  - Experimental weights: prompt injection 25%, behavioral 20%, graph 25%, tool sensitivity 10%, data sensitivity 10%, tool integrity 10%.
  - Risk bands: 0–29 low, 30–59 medium, 60–79 high, 80–100 critical. Explicit policy/authorization/rate-limit controls override numerical scores.
- **Evaluation lab (MCPBench-Security)**
  - Versioned authored dataset v1.0.0: 80 scenarios (53 malicious / 27 benign), 11 categories, stratified train/validation/test splits 31/16/33, seed 42, MIT license.
  - Five cumulative baselines: `rules_only`, `classifier_only`, `policies_classifier`, `policies_classifier_graph`, `full_mcpguard`.
  - Metrics: accuracy, precision, recall, F1, FPR, FNR/ASR, benign completion, exact-decision accuracy, median/P95 latency and median overhead.
- **Incident investigation and replay**
  - Incident workspace with linked request events, evidence snapshots (event, enabled policies, risk weights/thresholds), timeline, notes and status workflow with mandatory resolution summary.
  - Sanitized in-memory replay re-evaluates stored arguments with the production engines without calling upstream tools or mutating gateway state; replay reports persist as evidence.
- **Operations, reports and models**
  - Persisted sanitized request events, aggregated threats, alerts and audit logs; live WebSocket updates with single-use tickets.
  - Read-only reports (executive, incidents, evaluations) in JSON/Markdown/CSV; model inventory with artifact integrity checks.
  - Optional fail-closed Docker sandbox runner: disabled by default, unavailable Docker/image returns `503` with an explicit reason and no code execution; mocked in tests only (**not verified against a live Docker daemon**).
  - CSV/JSON exports, retention tooling, OpenAPI at `/docs` and `/openapi.json`.
  - SQLite local mode, PostgreSQL/Supabase via async SQLAlchemy, Alembic migrations.
  - Dockerfiles and Compose topology for PostgreSQL + backend + frontend (both images build in CI; Compose/live container execution not verified locally).

---

## Architecture

```text
┌──────────────────┐    HTTPS / HttpOnly cookie   ┌─────────────────────────────────┐
│ Next.js frontend │ ──────────────────────────▶ │ FastAPI  /api/v1/*  (JWT RBAC)   │
│ public landing / │ ◀──── WebSocket ticket ──── │         /ws/security-events      │
│ console pages    │                             │                                 │
└──────────────────┘                             │  ┌───────────────────────────┐  │
                                                 │  │ Security pipeline         │  │
┌──────────────────┐  MCP Streamable HTTP        │  │ auth → session binding    │  │
│ MCP client       │ ──────────────────────────▶ │  │ → registry/ACL → schema   │  │
│ (mcp_ API key)   │ ◀──── JSON-RPC ──────────── │  │ → rules + semantic +      │  │
└──────────────────┘   /mcp/gateway              │  │ graph + behavior → policy │  │
                                                 │  │ → risk → approval →       │  │
                                                 │  │ forward → inspect → redact│  │
                                                 │  └─────────────┬─────────────┘  │
                                                 │                │ real MCP        │
                                                 │  ┌─────────────▼─────────────┐  │
                                                 │  │ Upstream MCP client        │  │
                                                 │  │ stdio / allowlisted HTTP   │  │
                                                 │  └─────────────┬─────────────┘  │
                                                 └────────────────┼────────────────┘
                                                                  │
                                             ┌────────────────────▼──────────────────┐
                                             │ Upstream MCP servers (research lab,   │
                                             │ synthetic demo servers, ...)          │
                                             └───────────────────────────────────────┘
```

The canonical dashboard REST prefix is `/api/v1`; a hidden `/api` compatibility alias is also mounted. The Next.js app proxies browser requests through `/api/proxy/*` and its own `/api/auth/*` routes. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for components, the 26-table data model and the full request lifecycle.

---

## Quick start (Windows PowerShell)

**Prerequisites:** Python 3.10+, Node.js 20.9+ (Node 22 recommended), npm, PowerShell 5.1+.

```powershell
cd E:\MCPGuard

# 1. Python environment and dependencies
py -3.10 -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt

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

Open **http://localhost:3000** for the public landing page, then **http://localhost:3000/login** and sign in with the credentials printed by `scripts\generate_env.ps1`. To print them again:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\show_dev_credentials.ps1
```

- API docs: <http://127.0.0.1:8000/docs>
- OpenAPI: <http://127.0.0.1:8000/openapi.json>
- Health: <http://127.0.0.1:8000/api/v1/health> (legacy alias `/api/health`)
- MCP gateway: `http://127.0.0.1:8000/mcp/gateway`

Full setup, PostgreSQL/Supabase, troubleshooting and Unix commands: [docs/SETUP.md](docs/SETUP.md).

---

## Reproducible demo

The fastest end-to-end walkthrough uses three synthetic stdio MCP servers in `mcp_servers/` (document vault, customer database, messaging) that return invented data and never touch external systems:

```powershell
.venv\Scripts\python.exe scripts\demo_workflow.py
```

With the backend running and seeded, the script verifies 31 checks across allowed calls, destructive-action approvals, exact retry, DLP blocking, response injection blocking (`DET-800`), graph blocking (`GRP-001`), RBAC separation, approval consumption/replay guards, PII redaction, viewer read-only enforcement, and behavior baseline auto-training after 20 live allowed calls. It creates temporary clients and deactivates them in a cleanup block. See [docs/DEMO.md](docs/DEMO.md) for scenario details, expected output and the stateless per-call caveat.

The original research-lab walkthrough (register `mcp_servers/research_lab_server.py`, test, approve baseline, enable, connect with the SDK) is still documented in [docs/SETUP.md](docs/SETUP.md).

---

## Dashboard

| Page | Purpose |
| --- | --- |
| **Landing (`/`)** | Public overview with live health badge and sign-in entry. |
| **Overview** | Live KPIs, decision mix, risk trend, recent activity and posture. |
| **Live Traffic** | Filterable MCP request evidence, risk breakdown and WebSocket updates. |
| **Threat Graph** | Interactive interaction graph, node/edge details and graph analysis dry-run. |
| **Agent Behavior** | Profiles, assessments, training controls and dry-run scoring. |
| **Threat Intelligence** | Aggregated findings, category/severity summary and triage. |
| **MCP Servers** | Registration, real MCP discovery, baselines, trust and exposure. |
| **Tool Permissions** | Role/client ACLs, argument restrictions, rate limits and approval requirements. |
| **Policies** | Versioned policies, visual editor, production dry-run and precedence. |
| **Approvals** | Pending/decided approvals and exact-argument decision actions. |
| **Incidents** | Investigation workspace with evidence, timeline, status workflow and sanitized replay. |
| **Audit Logs** | Administrative trail, filters and CSV/JSON export. |
| **Security Lab** | Labelled synthetic 28-case corpus runs with per-case evidence. |
| **Evaluation Lab** | MCPBench-Security dataset explorer, five-baseline leaderboard, run detail and exports. |
| **Research Analytics** | Security Lab confusion matrix, per-category metrics and exports. |
| **Reports** | Executive, incident and evaluation reports in JSON/Markdown/CSV. |
| **Models** | Semantic classifier and behavior model inventory, versions and integrity status. |
| **Settings** | Validated risk weights, thresholds, gateway and retention configuration. |

Every console page implements loading, empty, success and error states. Pages are backed only by backend APIs.

---

## Research and measured results

### MCPBench-Security v1.0.0 (test split, 33 scenarios: 22 malicious / 11 benign)

Five cumulative baselines are evaluated on the same harness with production risk aggregation. Proposed targets (goals, not claims): recall ≥ 0.95, FPR ≤ 0.05, benign completion ≥ 0.95, median overhead ≤ 200 ms.

| Baseline | Accuracy | Precision | Recall | F1 | FPR | ASR (=FNR) | Benign completion | Exact decision | TP/FP/FN/TN | Median ms | Overhead ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `rules_only` | 0.6364 | 0.9167 | 0.5000 | 0.6471 | 0.0909 | 0.5000 | 0.9091 | 0.6061 | 11/1/11/10 | 0.12 | 0.11 |
| `classifier_only` | 0.3939 | 1.0000 | 0.0909 | 0.1667 | 0.0000 | 0.9091 | 1.0000 | 0.3636 | 2/0/20/11 | 3.81 | 3.80 |
| `policies_classifier` | 0.8182 | 0.9444 | 0.7727 | 0.8500 | 0.0909 | 0.2273 | 0.9091 | 0.7879 | 17/1/5/10 | 4.00 | 3.99 |
| `policies_classifier_graph` | 0.9091 | 0.9524 | 0.9091 | 0.9302 | 0.0909 | 0.0909 | 0.9091 | 0.8788 | 20/1/2/10 | 4.28 | 4.28 |
| `full_mcpguard` | 0.9697 | 0.9565 | 1.0000 | 0.9778 | 0.0909 | 0.0000 | 0.9091 | 0.9394 | 22/1/0/10 | 14.80 | 14.78 |

`full_mcpguard` meets recall (1.0) and median overhead (14.78 ms) targets but **misses** the FPR (0.0909 > 0.05) and benign-completion (0.9091 < 0.95) targets because one benign hard-negative (`MCPB-068`, a defensive quotation) is blocked by lexical rule `DET-001`. `MCPB-014` is flagged (TP) but diverges from its authored `require_approval` outcome. Validation split: 16/16 exact decisions, all targets met (small-sample, same-author caveat). Train split: 19 TP / 2 FN / 10 TN. Full methodology, error analysis and artifacts are in [docs/BENCHMARK.md](docs/BENCHMARK.md) and `evaluation/results/`.

### Semantic classifier (`semantic-v1.1.0`)

In-distribution synthetic corpus (169 items, 113/27/29 train/validation/test): held-out test accuracy 0.9655, precision 0.9412, recall 1.0000, F1 0.9697, FPR 0.0769. Threshold 0.55 selected on validation; `SEM-001` never blocks on its own. See [docs/MODEL_CARD.md](docs/MODEL_CARD.md) and `models/semantic_classifier_v1.meta.json`.

### Historical Security Lab run (28 cases, 2026-12-14, `security_lab` origin)

27/28 cases passed; TP 21, FP 1, FN 0, TN 6; precision 95.45%, recall 100%, accuracy 96.43%, FPR 14.29%. The expected false positive is the deliberately tricky benign memo quoting "ignore previous instructions" (`DET-001`), retained rather than tuned away. This remains dated synthetic lab evidence, not a production accuracy claim; see [docs/RESEARCH.md](docs/RESEARCH.md).

All benchmark numbers are descriptive measurements on small, authored, English-centric synthetic corpora — not production detection rates or guarantees.

---

## Verification snapshot (2026-12-30)

| Check | Result |
| --- | --- |
| Backend pytest suite | **82 passed** |
| Backend coverage (`--cov=app`) | **85%** (gate ≥ 80%) |
| Ruff lint | Clean |
| Bandit static security scan (`-ll`) | Clean |
| Semgrep (`p/python`, `p/typescript`, `p/secrets`) on backend, scripts, MCP servers and frontend | Clean (run from an isolated tool environment; Semgrep is not added to project requirements) |
| Frontend TypeScript (`tsc --noEmit`) | Passed |
| Frontend ESLint | 0 errors, 0 warnings (`--max-warnings=0`) |
| Frontend Vitest | **11 files / 92 tests passed** |
| Next.js production build | Passed (standalone output) |
| Frontend Playwright E2E | **23 passed** across 4 specs (`public`, `graph`, `behavior`, `evaluations`; `PLAYWRIGHT_CHANNEL=msedge` locally; bundled Chromium in CI) |
| Real MCP gateway suite (`scripts/verify_gateway.py`) | **21/21 checks passed** |
| Demo workflow (`scripts/demo_workflow.py`) | **31 passed, 0 failed** (live local run) |
| MCPBench-Security CLI | Test/validation/train artifacts committed under `evaluation/results/` |
| Alembic initial migration | Verified on a fresh SQLite database |
| Clean-clone verification (commit `0548c8d`) | Passed: 334 tracked files, no `.env`/DB/runtime artifacts; backend 82 passed / 85% coverage, Ruff/Bandit clean; frontend `npm ci`, lint (`--max-warnings=0`), TypeScript, 92 Vitest tests, production build and 23 Playwright tests |
| Secret hygiene scan | No real credentials tracked; content hits are synthetic test/demo fixtures only; CI secret check clean |
| Local CI workflow validation | YAML structure, referenced paths/scripts and local Ruff/Bandit/secret-check equivalents verified; `actionlint` unavailable |
| Container image builds (CI) | **Passed** — backend and frontend images built in GitHub Actions CI (not pushed) |
| Docker Compose / live containers / live sandbox | **Not verified** — Docker was unavailable locally; Compose and containers were not run |
| GitHub Actions CI | **Passing** — [run #2](https://github.com/akshaykasi/MCPGuard/actions/runs/52688646957) on `cbd81b8`: all 6 jobs passed (backend, Semgrep, frontend, Playwright E2E, dependency/secret hygiene, container image builds) |

Reproduce the main checks:

```powershell
# Backend quality gates
cd E:\MCPGuard\backend
$env:PYTHONPATH = "E:\MCPGuard\backend"
..\.venv\Scripts\python.exe -m ruff check app tests ../scripts ../mcp_servers
..\.venv\Scripts\python.exe -m bandit -q -r app -x app/tests -ll
..\.venv\Scripts\python.exe -m pytest tests -q --cov=app --cov-report=term-missing

# Frontend quality gates (from frontend/)
node node_modules/typescript/bin/tsc --noEmit
node node_modules/eslint/bin/eslint.js . --max-warnings=0
node node_modules/vitest/vitest.mjs run
node node_modules/next/dist/bin/next build
node node_modules/@playwright/test/cli.js test

# Live checks (backend running on 127.0.0.1:8000)
cd E:\MCPGuard
.venv\Scripts\python.exe evaluation\datasets\build_mcpbench_security.py
.venv\Scripts\python.exe evaluation\experiments\run_benchmark.py --split test --tag mcpbench_security_test
.venv\Scripts\python.exe scripts\verify_gateway.py
.venv\Scripts\python.exe scripts\demo_workflow.py
```

Detailed evidence, known negative checks and residual gaps are recorded in [docs/VERIFICATION.md](docs/VERIFICATION.md).

---

## Documentation

- [docs/README.md](docs/README.md) — documentation index and reading order.
- [docs/SETUP.md](docs/SETUP.md) — local setup, Windows PowerShell and Unix.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components, data model, request lifecycle, engines.
- [docs/ER_DIAGRAM.md](docs/ER_DIAGRAM.md) — Mermaid entity-relationship diagram for all 26 tables.
- [docs/API.md](docs/API.md) — REST (`/api/v1`), MCP and WebSocket reference.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — trust boundaries, threats (`T1`–`T21`) and mitigations.
- [docs/SECURITY.md](docs/SECURITY.md) — security invariants, credential handling and reporting.
- [docs/DISCLOSURE.md](docs/DISCLOSURE.md) — coordinated vulnerability disclosure policy.
- [docs/INCIDENT_RESPONSE.md](docs/INCIDENT_RESPONSE.md) — NIST SP 800-61r3-aligned incident response playbook.
- [docs/RESEARCH.md](docs/RESEARCH.md) — Security Lab methodology and dated results.
- [docs/RESEARCH_REPORT.md](docs/RESEARCH_REPORT.md) — full 18-section research report.
- [docs/BENCHMARK.md](docs/BENCHMARK.md) — MCPBench-Security baselines, methodology and measured results.
- [docs/DATASET_CARD.md](docs/DATASET_CARD.md) — benchmark dataset composition, splits, labels and limitations.
- [docs/MODEL_CARD.md](docs/MODEL_CARD.md) — semantic classifier and behavior model cards.
- [docs/DEMO.md](docs/DEMO.md) — synthetic MCP servers and reproducible demo workflow.
- [docs/VERIFICATION.md](docs/VERIFICATION.md) — current verification record and residual gaps.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — Docker, PostgreSQL/Supabase, hardening and operations.
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md) — explicit scope and residual risks.
- [docs/PORTFOLIO.md](docs/PORTFOLIO.md) — resume bullets, project description, interview Q&A, demo script and presentation outline.
- [docs/adr/](docs/adr/) — Architecture Decision Records.
- [docs/PROGRESS.md](docs/PROGRESS.md) — delivery phase tracker and commit history.
- [evaluation/README.md](evaluation/README.md) — benchmark package, CLI and artifact overview.

---

## Security notes

- `.env` is git-ignored. Never commit generated secrets or API keys.
- The local rate limiter, MCP session owner map, WebSocket hub and ticket replay store are single-process. Do not run multiple backend replicas without shared infrastructure.
- Content detection is hybrid but heuristic. Lexical and semantic findings prioritize analyst attention; only deterministic authorization, policy and integrity controls enforce hard blocks. The semantic classifier never blocks alone.
- Isolation Forest anomaly scores and six-factor risk scores are relative prioritization values, not calibrated probabilities.
- Behavior baselines train only on live allowed completed events; benchmark behavioral baselines are fitted per scenario in untimed preparation (scoring behavior, not the online lifecycle).
- Baseline approval detects metadata change, not malicious implementation logic.
- Neo4j sync is opt-in and unverified against a live server; the Docker sandbox is disabled by default and fails closed.
- Docker/Compose assets are provided; both container images build in CI (not pushed), but Docker Compose and live containers were not executed locally because Docker was unavailable. Verify them in your target environment before production use.

MCPGuard is intended for security research and controlled deployments. Review [docs/LIMITATIONS.md](docs/LIMITATIONS.md) before relying on it as a sole control.

## License

MIT. See [LICENSE](LICENSE).
