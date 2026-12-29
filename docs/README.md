# MCPGuard documentation

MCPGuard is a security gateway and research platform for the Model Context Protocol. These documents describe the system as implemented in this repository, with explicit evidence and limitations.

## Start here

| Document | Read it for |
| --- | --- |
| [SETUP.md](SETUP.md) | Prerequisites, Windows PowerShell and Unix setup, first run, migrations, troubleshooting. |
| [DEMO.md](DEMO.md) | Synthetic MCP servers and the reproducible `scripts/demo_workflow.py` walkthrough. |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, trust boundaries, request lifecycle, engines and data model. |
| [API.md](API.md) | Dashboard REST API (`/api/v1`), MCP gateway protocol, WebSocket, auth, pagination and exports. |
| [ER_DIAGRAM.md](ER_DIAGRAM.md) | Mermaid entity-relationship diagram for the 26 database tables. |
| [VERIFICATION.md](VERIFICATION.md) | Current test, lint, scan and live integration evidence. |

## Security

| Document | Read it for |
| --- | --- |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, adversaries, threats `T1`–`T21`, mitigations and residual risk. |
| [SECURITY.md](SECURITY.md) | Security invariants, credential handling, development/QA gates and reporting. |
| [DISCLOSURE.md](DISCLOSURE.md) | Coordinated vulnerability disclosure policy, scope, safe research and handling. |
| [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) | NIST SP 800-61r3-aligned incident response playbook using MCPGuard features. |
| [LIMITATIONS.md](LIMITATIONS.md) | Known scope limits and what the project deliberately does not claim. |

## Research and evaluation

| Document | Read it for |
| --- | --- |
| [BENCHMARK.md](BENCHMARK.md) | MCPBench-Security baselines, methodology, metrics, error analysis and reproduction. |
| [DATASET_CARD.md](DATASET_CARD.md) | Dataset composition, splits, labelling, provenance and limitations. |
| [MODEL_CARD.md](MODEL_CARD.md) | Semantic classifier and behavioral model cards, metrics and intended use. |
| [RESEARCH.md](RESEARCH.md) | Security Lab corpus, methodology and dated 28-case results. |
| [RESEARCH_REPORT.md](RESEARCH_REPORT.md) | Full 18-section research report with verified references. |
| [evaluation/README.md](../evaluation/README.md) | Benchmark package, CLI and committed artifacts. |

## Operations and delivery

| Document | Read it for |
| --- | --- |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Docker Compose, PostgreSQL/Supabase, migrations, hardening and operations. |
| [PORTFOLIO.md](PORTFOLIO.md) | Resume bullets, project description, LinkedIn post, interview Q&A, demo script and presentation outline. |
| [PROGRESS.md](PROGRESS.md) | Delivery phase tracker, commit history and environment blockers. |
| [adr/](adr/) | Architecture Decision Records (`0001`–`0012`). |

**Data-origin rule:** live operational pages show database-backed evidence produced by real MCP traffic and real administrative actions. Security Lab and Research Analytics show labelled synthetic data (`security_lab`). Evaluation Lab shows authored benchmark rows (`evaluation`). Neither synthetic origin creates live events or WebSocket broadcasts.
