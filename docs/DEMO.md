# Demo workflow and synthetic MCP servers

This guide explains the three local mock MCP servers and the reproducible
`scripts/demo_workflow.py` walkthrough. The servers are real MCP stdio servers
built with the official Python SDK, but every record, document, message and
customer is invented and no external system is touched.

## Synthetic MCP servers

All three servers live in `mcp_servers/` and run over stdio with
`FastMCP`. They never make network requests, open files, run SQL or invoke a
shell. Writes are simulated in process memory.

> **Stateless per-call caveat:** the gateway launches a fresh stdio upstream
> process for every discovery or tool call. In-memory changes made by
> `publish_document`, `update_customer_record`, `send_message` or
> `delete_message` therefore reset before the next call. Responses include
> `"persisted": false` to make this explicit.

| Server | Entrypoint | Tools | Notable behavior |
| --- | --- | --- | --- |
| Document | `mcp_servers/document_server.py` | `search_documents`, `get_document`, `publish_document` | Read-only search/read tools are open to all roles. `publish_document` is mutating (default ACL: administrator/developer), so the viewer role is blocked. `doc-001`–`doc-005` are benign synthetic documents. `doc-900` intentionally contains prompt-injection text that triggers response inspection (`DET-800`). |
| Database | `mcp_servers/database_server.py` | `list_tables`, `get_customer_profile`, `update_customer_record`, `export_customer_data` | Three invented customers (`CUST-1001`–`CUST-1003`) with synthetic email/phone fields. `get_customer_profile` is restricted by the seeded "Analyst+ for customer records" policy and its response is redacted (`SEN-005`). `export_customer_data` matches the seeded "Sensitive exports require approval" policy (exact arguments, single use). `update_customer_record` is mutating. No SQL is executed. |
| Messaging | `mcp_servers/messaging_server.py` | `list_channels`, `read_messages`, `send_message`, `delete_message` | Synthetic channels `general`, `security` and `ops` with six messages (`msg-001`–`msg-006`). `send_message` is mutating. `delete_message` is annotated `destructiveHint=true`, so default tool permissions require explicit human approval. Nothing is delivered externally. |

The existing `mcp_servers/research_lab_server.py` is separate from this demo and
is used by the original verification script.

## Running the demo

Prerequisites:

1. The backend has been set up and seeded with the default policies, roles,
   detection rules, runtime settings and security-lab corpus (see
   [SETUP.md](SETUP.md)).
2. `ALLOWED_SERVER_ROOT` points at the repository's `mcp_servers` directory
   (the generated `.env` uses `./mcp_servers` when the backend is started from
   the repository root), and `ADMIN_EMAIL` / `ADMIN_PASSWORD` are present in the
   local, git-ignored `.env`.
3. The backend is listening on `http://127.0.0.1:8000` (use `--base-url` for a
   different address).

From the repository root with the project virtual environment:

```powershell
.venv\Scripts\python.exe scripts\demo_workflow.py
```

Options:

- `--base-url http://127.0.0.1:8000` – backend address.
- `--skip-behavior` – skip the 20-call Isolation Forest baseline scenario.

The script:

- finds the three mock servers by slug, or registers them if missing;
- calls the real MCP discovery endpoint (`POST /api/v1/servers/{id}/test`),
  verifies the expected tools were discovered, approves only those known tool
  names as the metadata baseline, and enables each server;
- creates fresh temporary MCP clients (one per scenario) and deactivates all of
  them in a `finally` cleanup block when the run ends;
- leaves the server registrations, request events, approvals, audit records and
  any trained behavioral profile in the database; audit history is retained by
  design.

It assumes the seeded default policies and default tool permissions. If those
have been edited in the dashboard, reset the instance or restore defaults before
running the demo. Re-running is safe for the mock server registrations, but each
run adds real gateway request events to the local database.

## Scenarios and expected observations

| Scenario | Calls | Expected result |
| --- | --- | --- |
| Agent: allowed messaging | `list_channels`, `read_messages(ops, 2)` on the messaging server | Allowed; synthetic channel/message data returned. |
| Agent: destructive approval | `delete_message(msg-006)` → administrator approves → exact retry | First call is blocked with an `Approval request: <uuid>`; after approval the exact retry returns `"deleted": true`. |
| Agent: DLP | `send_message` containing a synthetic AWS-style access key assembled at runtime | Blocked before forwarding with `SEN-001`; no `"sent": true` in the result. |
| Agent: allowed document calls | `search_documents("travel handbook")`, `get_document("doc-001")` | Allowed; synthetic document data returned. |
| Agent: response inspection | `get_document("doc-900")` | Upstream response is withheld: `blocked unsafe tool output` with `DET-800`; injection text is not returned. |
| Agent: graph chain | `send_message` after the allowed document reads | Blocked as critical (`GRP-001`): sensitive read on the document server followed by an outbound call on the messaging server. |
| Exporter: role separation | Developer calls `get_customer_profile` | Blocked by the seeded analyst+ policy. |
| Exporter: approval lifecycle | `export_customer_data({"format": "json", "dataset": "summary"})` → approve → exact retry → repeat call → reject leftover request | Requires approval; exact retry returns `"record_count": 3` and `"synthetic": true`; the approval is marked `consumed_at`; a consumed approval cannot be decided again (`409`); a repeated call returns a new approval request and no data; that leftover request is rejected. |
| Analyst: PII redaction | `get_customer_profile(CUST-1001)` as `security_analyst` | Allowed, but the returned JSON contains `[REDACTED:email]` and `[REDACTED:phone]` instead of the synthetic email and phone values. |
| Viewer: RBAC | `search_documents("vendor onboarding")`, then `publish_document` as `viewer` | Search is allowed; the mutating publish call is blocked for the viewer role. |
| Behavior: baseline auto-training | 20 allowed completed `search_documents` calls with benign queries | On the 20th allowed completed call the gateway trains an inline Isolation Forest baseline for that client. `GET /api/v1/behavior/profiles/<subject_id>` shows an `active` profile with `sample_count: 20`, an `iforest-*` model version and a persisted artifact digest. |

The behavior scenario deliberately uses queries that match only the benign
synthetic documents. The malicious `doc-900` mentions words such as "gateway"
and "release", so a search using those terms would correctly have its response
blocked by response inspection. The 20 calls also stay below the seeded
per-client ceiling of 30 requests per 60 seconds. Training writes a runtime
artifact under `models/behavior/` (git-ignored) and a model-version row in the
database.

## Verified local run

On 2026-12-29 the script was run against a locally running backend
(`uvicorn app.main:app` on `127.0.0.1:8000`) with the seeded SQLite database.
Result: **31 passed, 0 failed**, exit code 0. The behavior scenario trained an
active profile from 20 allowed calls and referenced an `iforest-` model version.
The three mock servers and the script also pass `ruff check`.

A condensed copy of the verified output is useful for checking the expected
shape; wording of blocked messages can evolve:

```text
PASS  setup: document, database and messaging mock servers are trusted and enabled
PASS  allowed: developer lists synthetic messaging channels
PASS  allowed: developer reads synthetic channel messages
PASS  approval required: destructive delete_message is paused for human approval
PASS  approval decision: administrator approves delete_message
PASS  approved exact retry: delete_message executes once
PASS  DLP block: synthetic access key in outbound argument is denied (SEN-001)
PASS  allowed: document search returns synthetic results
PASS  allowed: document read returns synthetic content
PASS  response inspection: prompt-injection document output is blocked (DET-800)
PASS  graph block: document read followed by outbound send is denied (GRP-001)
PASS  RBAC block: developer cannot read customer profiles
PASS  approval required: sensitive customer export is paused
PASS  approval decision: administrator approves exact-argument export
PASS  approved exact retry: export executes once and returns synthetic summary
PASS  approval consumption: approved request is marked consumed
PASS  replay guard: repeated call cannot reuse approval and returns a new request
PASS  single-use guard: deciding a consumed approval is rejected
PASS  workflow cleanup: leftover duplicate approval request is rejected
PASS  allowed: security analyst reads synthetic customer profile
PASS  DLP redaction: email and phone are masked in the returned profile
PASS  allowed: viewer may use the read-only document search tool
PASS  RBAC block: viewer cannot invoke mutating publish_document
PASS  baseline: 20 live allowed document searches complete
PASS  baseline: 20th allowed completed call created an active profile
PASS  baseline: active profile references a persisted Isolation Forest model
```

The remaining passes in the run were the five temporary-client cleanup checks.

## Scope and limitations

- The demo uses SQLite, the local in-process semantic classifier artifact and
  local stdio mock servers. Docker, PostgreSQL and Neo4j were not available in
  the development environment and are not exercised by this script.
- Passing the demo is an integration check, not a benchmark result or a
  security certification. Benchmark metrics are reported separately in
  [BENCHMARK.md](BENCHMARK.md) and [RESEARCH.md](RESEARCH.md).
- The mock servers are intentionally simplistic: they demonstrate gateway
  behavior with deterministic data and are not representative production MCP
  servers.
- The demo uses the configured administrator session for baseline approval and
  approval decisions; separate analyst/viewer users are not required.
