# 0011. Optional Docker sandbox is disabled by default and fail-closed

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

Analysts investigating a payload may want to execute a short Python snippet in a
disposable environment. Executing submitted code on the gateway host would
directly undermine the gateway's security model. Docker was not installed in the
delivery environment, so any live-container claim would be unverified. The
project needed a conservative convenience that cannot run accidentally and cannot
silently fall back to host execution.

## Decision

- Ship the sandbox **disabled by default** (`SANDBOX_ENABLED=false`).
  Execution is allowed only when all three conditions hold:
  1. `SANDBOX_ENABLED=true`;
  2. Docker CLI and daemon are reachable;
  3. the configured image (`SANDBOX_IMAGE`, default `mcpguard-sandbox:local`) is
     already present locally. The runner never pulls images automatically.
- Fail closed: `GET /api/v1/sandbox/status` reports explicit `reason`,
  `execution_available`, `fail_closed: true` and a 10-second cached Docker probe
  (`fresh=true` bypasses cache). `POST /api/v1/sandbox/execute` requires
  `sandbox:execute` (administrators only via `*`), returns `503` with
  "No code was executed." when unavailable, and writes no audit entry on the
  fail-closed path.
- On the available path, construct a fixed Docker argv and send program code on
  stdin to `python -I -`; never interpolate code into argv, a shell or logs:
  `docker run --rm --name <uuid> --network none --memory <limit> --cpus <limit>
  --pids-limit <limit> --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m
  --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 -i <image>
  python -I -`.
  Validate code length (1-20,000 chars) and clamp requested timeout to
  `SANDBOX_TIMEOUT_SECONDS` (default 30). On expiry kill the CLI and attempt a
  best-effort `docker kill`. Cap stdout and stderr at 16,000 characters each with
  truncation flags.
- Every real execution attempt audits `sandbox.execute` with code SHA-256, byte
  length, timeout, exit code, duration, timeout flag, image and outcome; never
  audit code or output. Runtime spawn failures audit an outcome `failure` row.
  Output is untrusted text and must not be rendered as HTML.
- Document that resource limits and container hardening reduce risk but are not
  a hardened multi-tenant isolation boundary. Automated tests mock Docker
  availability/execution and verify argv, fail-closed behavior, timeout clamping
  and audit redaction; they do not run a real daemon in this environment.

## Consequences

- Default installation and CI cannot execute snippets; the feature cannot weaken
  a deployment unless an administrator explicitly enables it and preloads an
  image. Operators must build/load a suitable local Python image and validate it
  in staging before enabling.
- Live Docker execution remains **unverified here**; treat container escape,
  kernel/shared-resource attacks, daemon configuration and image provenance as
  residual risks. Run the daemon with least privilege and no untrusted co-tenants.
- Timeout handling covers host-side CLI kill and best-effort container cleanup;
  a wedged daemon may still leave a container until external cleanup.
- The sandbox is separate from upstream MCP server execution. It does not sandbox
  stdio/HTTP MCP servers, which run as the backend OS user or remote processes.

## Alternatives considered

- **Host subprocess with `python -c` or temp files.** Rejected: direct host code
  execution and filesystem/network exposure.
- **Auto-install/pull Docker images on demand.** Rejected: unexpected network
  egress, supply-chain risk and non-deterministic availability.
- **gVisor/Firecracker/microVM isolation.** Stronger isolation but not available
  in the environment and far outside the research scope; noted as future work.
- **Remove the sandbox entirely.** Kept as an opt-in experiment because the
  fail-closed path and audit trail can be tested, while the live risk is clearly
  bounded and documented.

## Evidence

- `backend/app/services/sandbox.py`: probe, status, fixed argv, stdin execution,
  timeout, output caps, audit fields.
- `backend/app/api/routers/sandbox.py`: RBAC (`sandbox:read`,
  `sandbox:execute`), fail-closed `503`, execution endpoint.
- `backend/tests/test_reports_models_sandbox.py`: no-CLI probes, hardened argv,
  fail-closed status, execute RBAC, 503/no-audit, mocked execution and timeout
  clamping/default, audit redaction, runtime-failure audit.
- [`../LIMITATIONS.md`](../LIMITATIONS.md) section 1 and
  [`../VERIFICATION.md`](../VERIFICATION.md) document the unverified live path.
