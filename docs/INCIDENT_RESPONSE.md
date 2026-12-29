# Incident Response Playbook

This playbook describes how to prepare for, detect, contain, eradicate, recover
from and learn from a security incident involving MCPGuard. It is written for the
project's own implementation and explicitly labels what the product does and does
not provide.

**Framework alignment:** the operational phases below follow the incident
response lifecycle in NIST SP 800-61 Rev. 3 (April 2025), which integrates
incident response with the NIST Cybersecurity Framework 2.0 functions
(Govern, Identify, Protect, Detect, Respond, Recover). The familiar runbook
labels - prepare, detect/analyze, contain, eradicate, recover, post-incident -
are retained for operational use. This is a conceptual alignment, not a
certification or legal compliance statement. See NIST SP 800-61r3,
DOI `10.6028/NIST.SP.800-61r3`.

**Scope:** incidents affecting an MCPGuard deployment: compromised MCP client
keys, malicious or tampered upstream MCP servers/tools, prompt-injection or
exfiltration attempts, policy/approval abuse, dashboard account compromise,
model-artifact tampering, incident/evidence exposure, optional Neo4j/sandbox
issues, and suspected backend host/database compromise. Organization-wide
incident command, legal notification and public communications remain the
operator's responsibility; MCPGuard provides evidence, replay and reporting
features, not paging or workflow automation.

## 1. Roles and prerequisites

| Role | Relevant MCPGuard permissions | Expected incident duties |
| --- | --- | --- |
| Administrator | `*` including users/clients, settings, servers, policies, sandbox/execute, Neo4j sync | Rotate secrets/keys, disable identities/servers, change settings, restore backups, approve emergency policy changes. |
| Security analyst | `incidents:read/write/replay`, `approvals:read/decide`, `threats:write`, `behavior:write`, `evaluations:write`, read-only servers/tools/clients, reports/models | Open/track the incident, preserve and link evidence, run sanitized replay, triage alerts and approvals, produce reports, recommend containment. |
| Developer | Read access; `evaluations:write`; no incident write or server/policy/user writes | Provide application/dependency context and reproduction input; do not perform containment changes without being assigned an appropriate role. |
| Viewer | Read-only | Observe status and dashboards; take no response actions. |
| Incident commander / legal / communications | Outside MCPGuard roles | Coordinate response, approvals, regulatory/contractual notification and external communication. |

There is **no built-in notification delivery, paging, automated escalation or
guaranteed response SLA**. Operators must define an out-of-band communication
channel and contact tree before an incident. Keep at least one break-glass path to
the backend host and database that does not depend on the compromised dashboard.

## 2. Severity and prioritization guidance

Use organizational severity definitions; the following examples are starting
points, not enforced SLAs:

- **Critical:** suspected active data exfiltration, destructive tool execution,
  compromised administrator/dashboard session or `JWT_SECRET`, exposed active
  MCP key with broad access, tampered/hostile upstream server with execution,
  confirmed backend host/database compromise, or sandbox escape suspicion.
- **High:** repeated unauthorized tool attempts, suspicious cross-server chain
  blocked by `GRP-001`, high-confidence prompt injection in responses, anomalous
  behavioral activity requiring approval, tampered/missing model artifacts,
  privilege or baseline changes without an approved change record, repeated
  gateway auth failures/alerts.
- **Medium:** isolated policy blocks, approval anomalies, drift flags, untrusted
  server registration attempts, unexpected configuration/export activity,
  failed sandbox invocations or Neo4j sync errors.
- **Low:** expected benign false positives (for example defensive text blocked
  by `DET-001`), unsuccessful login attempts below alert thresholds, synthetic
  Lab/Benchmark observations.

When in doubt, preserve evidence first and escalate rather than clean up.

## 3. Prepare

### 3.1 Deployment and access baseline

- Run **one backend process** per deployment. Do not add multiple uvicorn workers
  or backend replicas: MCP sessions, rate limits, WebSocket hub, used-ticket set
  and serialization locks are in-process. Document this in the runbook so an
  autoscaler or operator does not create undetected control gaps.
- Terminate TLS at a reverse proxy; expose only the proxy to untrusted networks.
  Keep PostgreSQL/Neo4j/port 8000 on restricted networks.
- Use unique secrets (`JWT_SECRET`, admin password, MCP client keys, database
  password, Neo4j credentials) from a secret manager; never reuse demo values.
  Set `ENVIRONMENT=production`, `DEBUG=false`, `AUTO_BOOTSTRAP=false`,
  `DEMO_CLIENT_KEY=` blank, and any seeded demo client deactivated.
- Run the backend as a dedicated non-root OS user. Restrict write access to
  `MODEL_DIR` and database files; keep backups and reverse-proxy logs in
  protected storage.
- Keep `ALLOWED_SERVER_ROOT` limited to reviewed entrypoints and
  `ALLOWED_HTTP_SERVER_HOSTS` to an exact minimal allowlist; restrict host egress.
- Review roles: use `administrator` sparingly, `security_analyst` for response
  staff, `developer` for engineering, `viewer` for read-only observers. Disable
  departed users/clients promptly.
- Keep clocks synchronized (NTP): JWT expiry, approval TTL, rate windows,
  incident timeline ordering and retention cutoffs depend on it.

### 3.2 Evidence and backup readiness

- Back up the database and model artifacts before incidents; **test restores** on
  a disposable environment. MCPGuard has no automated backup or restore
  verification. A backup contains secrets/hashes, audit records and incident
  evidence - protect it accordingly.
- Confirm retention policy and schedule (`scripts/maintenance.py retention`) but
  pause retention during an investigation. Retention deletes old audit logs,
  request events and Security Lab results; it preserves threats and approvals and
  clears optional links to deleted events.
- Ensure audit logging is working: review `GET /api/v1/audit-logs` and exports.
  Audit rows cover actions such as `auth.login`, `auth.login.failed`,
  `gateway.auth.failed`, `client.create/update/key.rotate`,
  `server.create/update/delete/baseline.approve`, `tool.permissions.update`,
  `settings.update`, `behavior.train`, `evaluation.run.create/export`,
  `graph.sync`, `sandbox.execute`, `incident.*`, exports and lab runs.
- Understand evidence limits: event payloads and audit details are sanitized for
  known patterns; incident evidence is capped at 64 KiB after sanitization;
  application audit/evidence rows are **not immutable against a database
  administrator** and there is no hash chain, WORM storage or SIEM forwarding.
  Use database backups, restricted DB access, reverse-proxy logs and external log
  shipping if needed.
- Keep reverse-proxy/container/host logs and DB backups together with MCPGuard
  evidence retention. Logs are unstructured stdout/stderr; there is no metrics or
  tracing backend.
- Validate monitoring for audit-failure/auth-failure alerts, pending approvals,
  blocked bursts, model availability/integrity and disk usage. No built-in alert
  delivery exists; configure external monitoring/on-call.
- Exercise the workflow periodically: run the demo/lab, create a test incident,
  capture evidence, run sanitized replay, export a report and resolve it with a
  resolution summary.

### 3.3 Optional components and known verification gaps

- Confirm whether `SANDBOX_ENABLED=true` was deliberately enabled, which image is
  loaded, and Docker daemon access. Default is disabled/fail-closed; live sandbox
  execution is unverified in the reference environment and is not a hardened
  multi-tenant boundary. Disable it during an investigation unless specifically
  needed.
- Confirm whether `NEO4J_URI` is configured and whether synchronization is used.
  Neo4j is optional, explicit-only and not live-verified here; treat Neo4j
  credentials/graph data as in-scope assets if enabled.
- Validate Docker Compose, PostgreSQL, Neo4j sync and live sandbox execution in
  staging before relying on them; these paths were not exercised in the delivery
  environment.

## 4. Detect and analyze

### 4.1 Detection sources

- **Live dashboard pages / REST:** Overview, Live Traffic, Alerts/Threat
  Intelligence, Threat Graph, Agent Behavior, Approvals, Audit Logs, Incidents,
  Reports, Models, Health (`GET /api/v1/health` includes additive component
  status for semantic classifier, behavior models, graph/Neo4j configuration,
  sandbox and evaluation dataset).
- **Alerts and event evidence:** blocked/approval decisions, `GRP-001`..`GRP-004`
  findings, `SEM-001`/`BEH-001` scores, model metadata/integrity, matched policy
  names, risk breakdown and latency. High-level classifications:
  - `DET-*` lexical/system and policy/rate-limit signals;
  - `SEN-*` data-loss/secret/PII findings;
  - `GRP-*` graph sequence findings;
  - `SEM-001` semantic classifier (never block);
  - `BEH-001` behavioral anomaly (never block).
- **Gateway/transport signals:** `gateway.auth.failed` audit rows, auth-failure
  bursts (`429`/alerts), session reuse with a different credential, upstream
  timeouts/errors, untrusted server or metadata fingerprint changes.
- **Administrative changes:** user/client/server/tool/policy/settings changes,
  baseline approvals, key rotations, evaluation/report/audit exports, sandbox
  attempts, graph sync, behavior training.
- **Origin check:** verify `data_origin` before acting. `live` means real gateway
  or administrative evidence. `security_lab` and `evaluation` rows are synthetic
  research data; they never create live request events, threats, alerts or
  WebSocket broadcasts and must not be treated as a live compromise.

### 4.2 Triage steps

1. Record the initial report, time (UTC), reporter, affected environment,
   symptoms and any known-safe contact channel outside the suspected compromise.
2. If a dashboard session or backend host is suspected compromised, do not rely
   solely on the dashboard for triage. Preserve logs/DB snapshots from the host
   or backup system first, then use isolated credentials/analysis.
3. Open an incident in MCPGuard (`POST /api/v1/incidents`, RBAC
   `incidents:write`): title, description, severity, category, optional active
   assignee and up to 50 `related_event_ids`. Unknown event IDs are rejected;
   duplicates are linked once; incident risk starts at the maximum linked event
   score. Incident creation is audited (`incident.create`).
4. Link relevant request events via create or
   `POST /api/v1/incidents/{id}/evidence` with `evidence_type="request_event"` and
   `ref_id`. Each link captures a detached control snapshot in evidence:
   sanitized `event_snapshot` (including `client_pk`), enabled
   `policy_snapshot`, `config_snapshot` (`risk_weights`, `thresholds`,
   `semantic_threshold`), `captured_at` and `snapshot_meta` (`event_sha256`,
   policy count). Snapshot keys override caller-supplied data. Policy regexes are
   retained as detached documents for replay; handle the evidence as sensitive.
5. Add notes, indicators, timeline entries or control evidence
   (`note|evidence|timeline|control`) with a title and optional data (capped at
   64 KiB after sanitization). Preserve IDs, timestamps, client/server/tool
   names, decisions, rule IDs, model versions, risk breakdowns and hashes; do not
   paste real secrets or personal data into tickets or chat.
6. Review the synthesized timeline (`GET /api/v1/incidents/{id}/timeline`) and
   evidence list. Statuses are `open`, `investigating`, `contained`, `resolved`,
   `closed`; every status change appends a timeline evidence record and updates
   are audited (`incident.update`).
7. When appropriate, run **sanitized in-memory replay**
   (`POST /api/v1/incidents/{id}/replay`, RBAC `incidents:replay`, audited
   `incident.replay`) to compare original decisions/risk with re-evaluation under
   snapshot and/or current policies:
   - body options (all optional): `use_snapshot_policies` (default true),
     `include_current_policies` (default false),
     `semantic_classifier_enabled` (default true);
   - replay mode is `sanitized_in_memory_replay`: it re-evaluates stored
     sanitized arguments using production pattern rules, optional local semantic
     classifier, current registry ACL checks (removed server/tool fails closed
     with `DET-100`), reconstructed snapshot policies plus optional current
     policies, a fresh isolated rate-limit counter seeded with one request, and
     snapshot risk weights/thresholds when available;
   - **no upstream call, no approval consumption, no request event/threat/alert/
     approval/policy-version/rate-limit writes**; the report is stored only as
     `replay` evidence, updates `replay_count`/`last_replayed_at` and writes the
     audit row (summary/options only, not full per-event results, and no
     WebSocket broadcast);
   - incidents with no linked `request_event` evidence return `422`; missing
     snapshots with no live event produce `status: "skipped"`;
   - replay is an analyst aid from sanitized stored arguments and current
     environment state; it cannot recover masked data or reproduce upstream
     effects. Repeated replays add evidence rows.
8. Export needed evidence/report views carefully. Report exports (`report.export`),
   audit exports (`audit.export`), event exports (`events.export`) and evaluation
   exports are audited; downloaded files and logs may contain sanitized sensitive
   data and must be stored in a protected evidence location.
9. Determine scope: which clients, users, servers, tools, tokens, credentials,
   model artifacts and data stores are affected; whether any call was forwarded
   upstream (review upstream logs and allowed decisions, not just blocks); whether
   any approval was granted/consumed; whether settings, policies, baselines or
   tool metadata changed.

## 5. Contain

Select containment proportional to severity and preserve evidence before making
destructive changes. Prefer disabling identities/servers and rotating secrets
over deleting rows, which can remove evidence.

- **Compromised or suspected MCP client key:** deactivate the client immediately
  via `PATCH /api/v1/clients/{id}` (`is_active=false`) or the Settings UI.
  Deactivation invalidates the credential on the gateway immediately. Rotate the
  key (`POST /api/v1/clients/{id}/rotate-key`) if the client must remain in
  service, and update the legitimate client out of band. Review that client's
  request events, live sessions, approvals and graph/behavior evidence.
- **Malicious, untrusted or compromised MCP server/tool:** disable the server
  (`PATCH /api/v1/servers/{id}` with `enabled=false`; optionally set
  `trust_status="untrusted"`). Disabling or untrusting removes its tools from the
  gateway immediately. Preserve server config, baseline history, tool metadata
  fingerprints and request events before any deletion. Do not delete evidence
  rows or approve new baselines during containment.
- **Compromised dashboard user/session:** deactivate the user or change their
  password via `PATCH /api/v1/users/{id}` (requires `users:write`); rotate
  `JWT_SECRET` to invalidate all dashboard sessions if widespread compromise is
  suspected. Note JWTs are HS256 and otherwise valid until expiry (default 8h);
  deactivating a user takes effect on the next request, but active tokens remain
  usable until expiry unless JWT_SECRET changes. Restrict network access to the
  dashboard/backend.
- **Suspected backend host compromise:** remove the host from untrusted networks
  and stop the MCPGuard service/containers while preserving memory/disk evidence
  per organizational procedure. Do not continue using the dashboard/API from a
  host you believe is compromised. Use an out-of-band clean environment for
  analysis.
- **Leaked secrets or upstream credentials:** rotate exposed MCP client keys,
  dashboard user passwords/admin password, `JWT_SECRET`, database credentials,
  `NEO4J_PASSWORD`/Neo4j credentials, `ALLOWED_HTTP_SERVER_HOSTS` upstream
  credentials and any secrets reachable by affected tools. Rotation of stored
  admin password in `.env` does **not** change the database user; change it via
  dashboard/API. Rotating `JWT_SECRET` signs out all dashboard sessions.
- **Malicious/suspicious policy or settings changes:** disable the offending
  policy/rule/setting or roll back to a reviewed configuration through audited
  endpoints (`policy.*`, `settings.update`, `tool.permissions.update`,
  `detection_rule.update`). Audit logs and policy versions are immutable records
  at the application level; do not try to edit them.
- **Model artifact issue:** if semantic/behavior artifacts are missing, tampered
  or suspect, treat `MODEL_DIR` as compromised. Remove/quarantine suspect runtime
  behavior artifacts and let profiles fall back to `cold_start`; replace the
  semantic artifact only from a reviewed, digest-matched source. Do not rely on
  affected scores until restored and verified.
- **Optional sandbox:** disable `SANDBOX_ENABLED` or block Docker daemon access
  if abuse/escape is suspected. Review `sandbox.execute` audit rows; code/output
  were not stored in audit by design, so preserve any external container logs.
- **Optional Neo4j:** stop explicit `POST /api/v1/graph/sync`, rotate Neo4j
  credentials and isolate Neo4j if compromised. NetworkX/database evidence
  remains the source of truth; do not rely on Neo4j as authoritative.
- **Incident evidence integrity:** if database compromise is suspected, preserve
  backups and host logs before remediation; MCPGuard cannot prove evidence was
  not altered by a DB administrator. Export/collect needed records from trusted
  backups and restrict DB access.
- **Rate-limit or key abuse:** deactivate offending clients, lower limits/tighten
  policies if appropriate, and account for the fact that rate limits are
  per-process and reset on restart; do not restart to "clear" an incident.

## 6. Eradicate and recover

1. Identify and fix the root cause: rotate every credential exposed to the
   compromised actor, remove unauthorized users/clients/servers/policies, patch or
   replace the vulnerable component, and clean affected host/container images.
2. Rebuild from trusted images/backups where host or database integrity is in
   doubt. Do not restore a backup that is itself within the attacker's influence
   without validating it.
3. Restore database and model artifacts from verified backups if needed. Confirm
   migrations/schema compatibility. Remember: runtime behavior artifacts are
   derived per-client files; semantic classifier artifacts are versioned files.
   Model registry reports integrity; missing/tampered behavior artifacts fall back
   to cold start.
4. Start a clean backend from trusted code, with fresh secrets, the intended
   production environment variables, `AUTO_BOOTSTRAP=false`, and optional features
   disabled unless needed (`SANDBOX_ENABLED=false` by default).
5. Re-verify before reconnecting MCP clients:
   - `GET /api/v1/health` reports database ok, gateway counts and expected
     components; no unexpected component errors.
   - Dashboard login works over HTTPS, the `mcpguard_access_token` cookie is
     HttpOnly/Secure/SameSite=Lax, and unauthenticated API calls return `401`/`403`
     appropriately.
   - A WebSocket connection obtains a one-time ticket and connects; origin/ticket
     failures reject as expected.
   - Re-run Security Lab and MCPBench-Security as sanity/regression checks (they
     are synthetic only and must not create live events).
   - Confirm semantic classifier availability/version and inspect behavior
     profile/version integrity.
   - Re-approve server baselines and trust only after verifying tool metadata;
     re-enable servers/clients gradually.
   - Perform one allowed call and one policy-blocked call through `/mcp/gateway`;
     verify event evidence, audit rows and WebSocket delivery.
   - Verify audit exports, reports and retention are functioning; confirm backup
     schedule restored and test a restore separately.
6. If sandbox/Neo4j were part of the incident, enable them only after staging
   validation, credential rotation and image/graph validation.
7. Update the incident status to `contained`/`resolved` as appropriate. Resolving
   or closing **requires a non-blank `resolution_summary`**; entering
   `resolved`/`closed` sets `closed_at`, and reopening clears it. Every status
   change appends timeline evidence and is audited.

## 7. Post-incident activity

- Complete the incident record: root cause, affected assets/data, timeline
  (using the synthesized incident timeline plus external logs), actions taken,
  evidence collected, data exposure assessment, notification decisions and
  corrective actions. Capture the resolution summary in the incident; do not put
  real secrets or unnecessary PII in it.
- Export needed reports (`GET /api/v1/reports/{executive|incidents|evaluations}`)
  and audit/event evidence for authorized stakeholders; exports are audited and
  may contain sanitized sensitive content. Store them in a protected evidence
  repository.
- Review whether existing detection rules, policies, server/tool baselines,
  allowlists, rate limits, approval settings, RBAC assignments and model artifacts
  need updates. Any change to rules/policies/models requires regression testing
  (Security Lab, MCPBench-Security, gateway verification) without tuning on the
  benchmark test split.
- Add new mislabeled benign hard negatives or attack scenarios to a **new**
  benchmark/lab version only through review and documented versioning; do not
  relabel or delete existing failed cases.
- Restore normal retention only after evidence preservation and legal/contractual
  requirements are satisfied. Retention is applied by
  `scripts/maintenance.py retention --apply` (audited
  `maintenance.retention`), not automatically by a built-in scheduler.
- Conduct a blameless lessons-learned review, record follow-up owners/dates
  outside MCPGuard if no workflow exists, and update this playbook, threat model,
  detection rules, tests and deployment controls.
- Communicate with affected parties/regulators as required by your organization.
  MCPGuard does not provide legal notification, compliance reporting or public
  disclosure workflows. If the incident is a suspected vulnerability in MCPGuard
  itself, coordinate disclosure through the private process in
  [`DISCLOSURE.md`](DISCLOSURE.md); do not open a public issue.

## 8. Evidence handling and communication rules

- Prefer sanitized snapshots and hashes over raw secrets. When a real secret may
  have been exposed, rotate it first and note that rotation occurred; do not
  copy the secret into tickets, chat, incident descriptions or report fields.
- Incident evidence and audit rows are application records, not court-certified
  forensics. Database administrators can modify them; restrict access, take
  immutable backups, sync logs to an external system if required, and document
  chain of custody externally.
- The gateway inspects bounded arguments/responses (default 64,000 bytes and
  256,000 bytes) and sanitizer coverage is pattern-based; unknown secret formats
  or data beyond bounds may remain in stored evidence. Treat exports, incident
  evidence and logs as sensitive.
- WebSocket is best-effort: disconnected clients do not receive missed events.
  Use REST endpoints and exports to reconstruct timelines.
- The Security Lab and MCPBench-Security are synthetic (`security_lab`,
  `evaluation`). Do not cite them as evidence of a live compromise or as proof of
  production detection accuracy.

## 9. Quick checklist

**Prepare**
- [ ] Unique secrets set; demo key/client removed or deactivated; production env valid.
- [ ] Single backend process; TLS/reverse proxy/network restrictions in place.
- [ ] Backups scheduled and restore-tested; retention reviewed; logs collected externally.
- [ ] Roles least-privilege; out-of-band contact path known; optional components understood.

**Detect / analyze**
- [ ] Triage alert/event with `live` origin and UTC timestamps; preserve logs/DB.
- [ ] Create incident and link relevant events (max 50 per create; evidence add can link more).
- [ ] Capture notes/control evidence; review timeline; run sanitized replay if useful.
- [ ] Identify affected clients/users/servers/tools/credentials/data; check upstream activity.

**Contain**
- [ ] Deactivate/rotate compromised clients, users, keys, JWT secret and reachable credentials.
- [ ] Disable/untrust malicious servers; freeze offending policies/settings via audited changes.
- [ ] Disable sandbox/Neo4j sync if implicated; stop retention; preserve evidence.

**Eradicate / recover**
- [ ] Fix root cause; rebuild from trusted images; restore verified backups/artifacts.
- [ ] Verify health, auth boundary, WebSocket, models, lab/benchmark, allowed/blocked gateway call.
- [ ] Re-approve baselines and re-enable access gradually; confirm monitoring.

**Post-incident**
- [ ] Resolve/close with non-blank `resolution_summary`; export reports/audit evidence.
- [ ] Update rules/policies/threat model/tests with versioned changes; restore retention.
- [ ] Complete lessons-learned and required notifications outside MCPGuard.
