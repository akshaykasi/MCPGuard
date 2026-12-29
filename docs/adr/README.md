# Architecture Decision Records

This directory records the architectural decisions that shape MCPGuard as it is
implemented in this repository. Each ADR states the context, the decision, the
consequences and the alternatives considered. The records are descriptive: they do
not claim that every deployment path has been exercised. See
[`../VERIFICATION.md`](../VERIFICATION.md) and
[`../LIMITATIONS.md`](../LIMITATIONS.md) for the current evidence and open gaps.

## Format and status

- **Status:** `Accepted` for decisions in force in the current release line (0.1.x);
  superseding decisions would be added as new ADRs rather than editing history.
- **Recording date:** 2026-12-29 for the initial set below. The underlying code was
  implemented across the commits listed in [`../PROGRESS.md`](../PROGRESS.md).
- **Scope:** backend architecture, security semantics, research methodology,
  investigation workflow and the browser boundary. Operator procedures live in
  [`../DEPLOYMENT.md`](../DEPLOYMENT.md) and
  [`../INCIDENT_RESPONSE.md`](../INCIDENT_RESPONSE.md).

## Index

| ADR | Decision | Primary evidence |
| --- | --- | --- |
| [0001](0001-canonical-api-versioning.md) | Canonical `/api/v1` API with a hidden legacy `/api` alias | `backend/app/main.py`, [`../API.md`](../API.md) |
| [0002](0002-single-process-state.md) | Single backend process; in-process runtime state is explicit | [`../LIMITATIONS.md`](../LIMITATIONS.md), [`../DEPLOYMENT.md`](../DEPLOYMENT.md) |
| [0003](0003-deny-overrides-policies.md) | Deny-overrides policy aggregation | `backend/app/policies/engine.py`, `backend/tests/test_policies.py` |
| [0004](0004-exact-argument-single-use-approvals.md) | Exact-argument, single-use approvals | `backend/app/services/approvals.py`, `backend/tests/test_approvals.py` |
| [0005](0005-hybrid-detection-non-autonomous-models.md) | Hybrid detection; semantic classifier is not autonomous | [`../MODEL_CARD.md`](../MODEL_CARD.md), `backend/app/detectors/semantic.py` |
| [0006](0006-six-factor-risk-scoring.md) | Explainable six-factor risk scoring with explicit overrides | `backend/app/security/risk.py` |
| [0007](0007-graph-source-of-truth.md) | NetworkX is the graph source of truth; Neo4j sync is explicit | `backend/app/graph/`, `backend/tests/test_graph.py` |
| [0008](0008-behavioral-fail-safe.md) | Per-client hybrid Isolation Forest with cold-start and integrity fail-safes | [`../MODEL_CARD.md`](../MODEL_CARD.md), `backend/app/behavior/` |
| [0009](0009-benchmark-methodology.md) | MCPBench-Security methodology, targets and honest misses | [`../BENCHMARK.md`](../BENCHMARK.md), [`../DATASET_CARD.md`](../DATASET_CARD.md) |
| [0010](0010-incident-replay-isolation.md) | Sanitized in-memory incident replay is side-effect free | `backend/app/services/incidents.py`, `backend/tests/test_incidents.py` |
| [0011](0011-fail-closed-sandbox.md) | Optional Docker sandbox is disabled by default and fail-closed | `backend/app/services/sandbox.py`, `backend/tests/test_reports_models_sandbox.py` |
| [0012](0012-frontend-auth-proxy-boundary.md) | HttpOnly cookie, Next proxy and data-origin boundary | `frontend/app/api/`, `frontend/proxy.ts` |

## Template

```markdown
# NNNN. Title

- Status: Accepted
- Date: YYYY-MM-DD
- Deciders: MCPGuard maintainers

## Context
## Decision
## Consequences
## Alternatives considered
## Evidence
```
