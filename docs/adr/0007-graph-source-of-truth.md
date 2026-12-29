# 0007. NetworkX is the graph source of truth; Neo4j sync is explicit

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

Cross-server tool chains (for example reading sensitive data on one server and
sending it out through another) are hard to see in isolated request checks. The
project required graph threat intelligence with causal, traceable evidence and
optional Neo4j support. Neo4j is not available in the delivery environment, so
making it a hard runtime dependency would leave the core path untested and
unusable locally. A graph visualization also must not imply edges exist when
there is no recorded evidence.

## Decision

- Make the deterministic Python analyzer and database history the source of
  truth. `analyze_sequence` is a pure function used by the live gateway, the
  benchmark harness, replay and tests. Live queries load the client's prior
  `live` events from the last 7 days, capped at 300, ordered chronologically;
  graph analysis considers a 15-minute lookback for cross-server evidence.
- Implement four explainable rules:
  - `GRP-001` (critical, hard block): prior allowed sensitive read on server A
    followed by an outbound/destructive call on server B within the lookback.
  - `GRP-002` (high, require_approval): novel rapid cross-server transition
    (within 120 seconds) into a mutating/outbound call, with at least 3 prior
    history items and a transition absent from observed history.
  - `GRP-003` (low, monitor): first-time tool after at least 5 prior calls.
  - `GRP-004` (high, require_approval): first-time high-sensitivity resource
    class after at least 3 prior calls.
  Each finding carries a node/edge evidence path
  (`client -> source tool/server -> target tool/server`) and metadata.
- Build the dashboard/export graph projection with NetworkX `MultiDiGraph` in
  `graph/builder.py`; nodes/edges are derived from persisted evidence, not
  invented.
- Make Neo4j opt-in and explicit:
  - `GRAPH_BACKEND=networkx` by default; Neo4j is only attempted when `NEO4J_URI`
    is configured.
  - Synchronization happens only via `POST /api/v1/graph/sync` (authorized), not
    on startup, request path or a background timer.
  - Sync validates URI/config, allowlists node labels and relationship types
    (`INVOKED`, `HOSTED`, `TRIGGERED`) and uses parameterized Cypher. Failures
    surface as sanitized errors rather than affecting gateway availability.
  - Unit tests exercise sync behavior with a fake driver. Live Neo4j connectivity
    and query compatibility are **not verified** in this environment.
- Expose read endpoints (`/graph`, `/graph/nodes/{id}`, `/graph/neo4j/status`) and
  a dry-run `POST /graph/analyze`; dry-run does not persist or call upstreams and
  requires `graph:read`. Explicit `POST /graph/sync` requires `policies:write`
  and returns `503` when Neo4j is unconfigured.

## Consequences

- Graph analysis works in local SQLite mode with no external services. Gateway
  latency includes a bounded database read plus pure analysis only when enabled.
- A determined client can stay below lookback/history thresholds and evade these
  heuristics; first-time legitimate cross-server workflows can produce findings.
- Keyword-based verb/resource classification is coarse; `GRP-003` is monitoring
  only and only `GRP-001` independently hard-blocks.
- Neo4j is an exploration/export convenience, not authority. If sync is skipped or
  stale, NetworkX/API projections remain the reference and Neo4j may diverge.
- Incident replay reuses stored event snapshots and current registry access
  checks rather than querying live graph history for new edges; replay reports
  the same deterministic analyzer where applicable.

## Alternatives considered

- **Neo4j as primary store.** Rejected: unavailable locally, adds an operational
  dependency to the enforcement path and would remain unverified.
- **Automatic/implicit background sync.** Rejected: hidden side effects, unclear
  failure semantics and difficult-to-reproduce graph state.
- **Graph database only in UI.** Rejected: violation rules need causal evidence
  and must run in-process during gateway evaluation.

## Evidence

- `backend/app/graph/analyzer.py`, `builder.py`, `neo4j_sync.py`.
- `backend/tests/test_graph.py` (12 tests covering `GRP-001`-`GRP-004`, paths,
  projection, dry-run, RBAC, OpenAPI and fake-driver sync/status).
- `scripts/demo_workflow.py` (31/31 checks includes a live `GRP-001` block).
- [`../LIMITATIONS.md`](../LIMITATIONS.md) sections 2 and 3 and
  [`../VERIFICATION.md`](../VERIFICATION.md) Neo4j gap.
