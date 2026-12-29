# 0001. Canonical `/api/v1` API with a hidden legacy alias

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

The inherited MCPGuard baseline exposed its management API under `/api`. The
research delivery needed a stable versioned contract for the dashboard, scripts
and external clients without breaking existing local tooling in the same change.
The browser also uses Next.js-owned `/api/auth/*` and `/api/proxy/*` routes, so
the FastAPI namespace and the frontend namespace must remain unambiguous.

## Decision

- Mount the single FastAPI management router at `/api/v1` as the canonical prefix.
- Keep the same router mounted at `/api` as a compatibility alias, excluded from
  the OpenAPI schema (`include_in_schema=False`). Both prefixes use the same
  authentication, RBAC dependencies, handlers and validation.
- Generate OpenAPI only for the canonical paths. The OpenAPI document and
  [`../API.md`](../API.md) use `/api/v1`.
- The Next.js dashboard forwards browser calls through `/api/proxy/[...path]` to
  `${BACKEND_URL}/api/v1/<encoded path>`; `/api/auth/login` and
  `/api/auth/logout` belong to Next.js and are not FastAPI routes.
- Keep `/mcp/gateway` and `/ws/security-events` outside `/api/v1` because they are
  the MCP transport and event stream, not versioned REST resources.

The legacy alias is a compatibility bridge, not a second API. `scripts/verify_gateway.py`
still logs in through the legacy `/api/auth/login` alias; new scripts and docs use
`/api/v1`.

## Consequences

- New clients have one documented versioned base path. Future breaking changes can
  introduce `/api/v2` without moving `/mcp` or `/ws`.
- The alias must receive the same security review as the canonical route; because
  it is the same router, behavioral drift is limited to path-dependent middleware
  or frontend assumptions.
- OpenAPI consumers cannot discover the alias. Tests still cover legacy-alias
  behavior so existing tooling does not silently break.
- Path handling in the Next proxy URL-encodes each path segment before forwarding,
  preventing path-segment confusion at the proxy boundary.

## Alternatives considered

- **Replace `/api` immediately with `/api/v1`.** Rejected because inherited local
  scripts and verification helpers would break in the same delivery.
- **Use a header or query-string version.** Rejected as less visible and more error
  prone for curl, browser and documentation use.
- **Expose both prefixes in OpenAPI.** Rejected because every endpoint would appear
  twice and clients could not tell which path is preferred.

## Evidence

- `backend/app/main.py`: canonical and alias router mounts, hidden alias, OpenAPI
  generation, middleware path checks.
- `frontend/app/api/proxy/[...path]/route.ts`: forwards to `/api/v1`.
- `backend/tests/test_reports_models_sandbox.py` and other API tests cover legacy
  alias behavior alongside canonical routes.
- [`../API.md`](../API.md) documents `/api/v1`, the alias and Next-owned routes.
