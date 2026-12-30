# Coordinated Vulnerability Disclosure Policy

This policy explains how to report a suspected security vulnerability in MCPGuard,
what is in scope, how reports are handled and what good-faith security research is
welcome. It complements the security model in [SECURITY.md](SECURITY.md), the
threat model in [THREAT_MODEL.md](THREAT_MODEL.md), the incident response playbook
in [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) and the non-claims in
[LIMITATIONS.md](LIMITATIONS.md).

## 1. Supported versions

MCPGuard is pre-1.0 research software. This policy applies to the current
**0.1.x** release line. There is no long-term support branch; security fixes target
the current release and older snapshots are not maintained.

Always report the affected version or commit and enough deployment context for the
issue to be reproduced. Reports against modified forks or deployments may be
considered, but the maintainers can only confirm and fix issues in this repository.

## 2. Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a suspected
vulnerability.** Public disclosure before a fix can put users at risk.

Use the **private security-reporting channel provided by the repository host where
you obtained MCPGuard** (for example, a private GitHub security advisory). If the
project was delivered without a private security-reporting channel, contact the
maintainer directly through the channel used to deliver the repository.

- There is **no public security email address**, bug bounty program, paid reward or
  guaranteed response SLA in this repository.
- Please keep the report private until a fix is available and coordinated
  disclosure has been agreed.
- If you are unsure whether something is in scope, report it privately and let the
  maintainers triage it rather than testing it publicly.

### What to include

Provide as much of the following as is safe and relevant:

- affected version/commit and deployment mode (SQLite or PostgreSQL, local or
  container, which optional features are enabled);
- the affected surface or component:
  - dashboard REST API `/api/v1/*` and its hidden legacy `/api/*` alias;
  - MCP gateway `/mcp/gateway` (Streamable HTTP, stdio and allowlisted HTTP
    upstreams);
  - WebSocket `/ws/security-events` and one-time tickets;
  - Next.js dashboard, `/api/auth/*` routes and `/api/proxy/*` boundary;
  - policy engine, approvals, sanitization/DLP, risk scoring, lexical rules,
    semantic classifier, graph analyzer or behavioral analytics;
  - Security Lab, Evaluation Lab/MCPBench-Security, incident replay or reports;
  - model artifacts and `/api/v1/models/*`;
  - optional Neo4j sync or the disabled-by-default Docker sandbox;
  - scripts, bundled MCP servers, migration/seed tooling or CI workflows;
- prerequisites, configuration details and minimal reproduction steps;
- observed impact, including whether live traffic, credentials, audit/incident
  evidence or personal data could be exposed, modified or destroyed;
- sanitized logs, screenshots or a minimal proof of concept;
- any suggested mitigation, if you have one.

**Do not include real credentials, API keys, session cookies, personal data or
production database dumps.** Use synthetic values, the bundled synthetic lab and
benchmark corpora, or a disposable local instance. If a real secret may have been
exposed, rotate it first and say so in the report rather than sending the secret.

## 3. In scope

Vulnerabilities in MCPGuard's own code, configuration defaults and documented
security invariants are in scope. Examples include:

- authentication, session, RBAC or API-key bypass on the dashboard API, gateway or
  WebSocket;
- cross-client MCP session reuse, missing gateway authentication, or a tool call
  reaching an upstream before required checks complete;
- bypass of deny-overrides policy aggregation, rate limits, tool ACLs, approval
  binding, expiry, single-use consumption or replay protection;
- tool-call arguments or upstream responses that evade inspection to bypass a
  deterministic block, response withholding or required redaction in a way that
  contradicts a documented control;
- leakage of secrets, tokens or personal data in stored evidence, exports,
  WebSocket messages, incident snapshots or logs beyond what the sanitizer is
  documented to catch;
- failure of Security Lab, Evaluation Lab or incident replay isolation (for
  example, creating live events, contacting upstream tools, consuming approvals or
  mutating gateway state);
- unauthorized state changes or audit gaps in administrative, evaluation,
  incident, report or sandbox endpoints;
- issues in the Next.js auth/proxy boundary, stored XSS in operational views, or
  fabricated/unsafe origin labeling;
- path traversal, SSRF, entrypoint/host allowlist bypass or unsafe upstream
  handling;
- model-artifact tampering that bypasses documented integrity behavior, or
  semantic/behavioral components autonomously blocking;
- fail-open behavior in the optional sandbox or Neo4j sync that contradicts their
  documented fail-closed/explicit-only design;
- vulnerabilities in the bundled MCP servers or scripts when used as documented;
- benchmark/dataset integrity issues that invalidate reported results.

## 4. Out of scope and non-claims

The following are not security vulnerabilities under this policy unless they
directly contradict a documented invariant:

- the known limitations listed in [LIMITATIONS.md](LIMITATIONS.md) and
  [THREAT_MODEL.md](THREAT_MODEL.md), including:
  - single-process session, rate-limit, WebSocket-hub and ticket-replay state;
  - absence of MFA, SSO, SCIM, self-service password reset or a JWT revocation
    list;
  - no server-side token revocation beyond user deactivation or rotating
    `JWT_SECRET`;
  - pattern-based sanitization missing unknown formats or content beyond
    configured inspection bounds;
  - evidence and audit rows being mutable by a database administrator (no hash
    chain or WORM storage);
  - stdio upstreams running as the backend OS user with no OS sandbox;
  - no CSP/HSTS set by the application (deploy at the reverse proxy);
  - heuristic risk scores, semantic/behavioral outputs not being calibrated
    probabilities and not blocking autonomously;
  - no multi-tenancy, high availability or distributed rate limiting;
- missing security headers or TLS configuration in a particular deployment, unless
  the documented application behavior itself is wrong;
- issues that require a compromised backend host, container runtime, database
  administrator, reverse proxy or dependency;
- vulnerabilities in third-party dependencies or base images with no
  MCPGuard-specific exploit path (report those upstream, though a courtesy copy is
  welcome);
- volumetric denial of service, credential stuffing against your own users,
  physical access or social engineering;
- automated scanner output with no demonstrated impact or reproduction;
- documentation typos or broken links that have no security consequence (ordinary
  issues are welcome publicly).

**Unverified deployment paths:** Docker Compose/live container execution, live
PostgreSQL/Supabase, live Neo4j sync and live Docker sandbox execution were not
exercised in the original delivery environment (both container images build in
GitHub Actions CI, but the stack was not run). A concrete implementation or
configuration vulnerability in those paths is still in scope and welcome; claims
that they "should have been tested live" are already documented gaps.

## 5. Safe research guidelines

Good-faith security research that follows this policy is welcome. To protect users
and keep research lawful:

- Test only systems you own or have explicit permission to test. Do **not** test
  the project's maintainers' systems, other users' deployments, third-party MCP
  servers or any system you do not control. This policy does not authorize testing
  against third parties.
- Prefer a disposable local instance with synthetic data and the bundled demo/lab
  corpora. Use unique local credentials and avoid production secrets.
- Do not intentionally access, modify, retain or disclose data belonging to others;
  stop if you encounter real personal data or credentials and report it privately.
- Do not degrade service, delete data, alter production configuration, establish
  persistence, or attempt lateral movement beyond what is necessary to demonstrate
  the issue.
- Use the minimal proof of concept needed; avoid automated high-volume scanning or
  brute force.
- Comply with applicable laws and organizational policies. This policy is not a
  waiver of law or a promise of legal immunity.

Maintainers will not pursue action against researchers who act in good faith and
follow this policy, but this statement cannot bind third parties, hosting
providers or override legal obligations.

## 6. Handling and coordinated disclosure

1. **Acknowledgement.** Maintainers aim to acknowledge a private report through
   the same channel, but there is no guaranteed response time or SLA and this is
   not a supported commercial product.
2. **Triage.** Maintainers will try to reproduce the issue, assess affected
   versions and severity, and ask clarifying questions. You may be asked to keep
   the report and technical details confidential while a fix is developed.
3. **Fix and validation.** For confirmed issues, maintainers will prepare a fix in
   the current 0.1.x line where feasible, add regression tests, and review
   documentation and threat-model updates. The issue may be documented as a known
   limitation if a full fix is not feasible.
4. **Disclosure.** Maintainers will coordinate a disclosure date with the reporter
   through the private channel. A public advisory or release note may be published
   after a fix is available or after an agreed period, including when a report is
   declined or cannot be fixed. Reporters may be credited by name or handle unless
   they prefer otherwise.
5. **Urgent risk.** If the issue appears to affect live users, maintainers may
   privately warn affected parties or take protective action before a full fix.
   Reporters should avoid public disclosure until a fix or agreed date is in place.

If you do not receive a response through one private channel, you may try the
alternate private channel used to deliver the repository; do not move the report
to a public issue while a fix is pending.

## 7. Related documents

| Document | Purpose |
| --- | --- |
| [SECURITY.md](SECURITY.md) | Security model, invariants, credential handling and reporting summary. |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, trust boundaries, threats `T1`–`T21` and residual risk. |
| [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) | Steps to follow if a deployment is compromised. |
| [LIMITATIONS.md](LIMITATIONS.md) | Known scope limits and non-claims. |
| [VERIFICATION.md](VERIFICATION.md) | Tests, scans and live/unverified surfaces in the current release. |
