# 0012. Frontend auth, proxy and data-origin boundary

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

The dashboard must authenticate users against the FastAPI backend without
exposing bearer tokens to browser JavaScript, must avoid making the Next.js
server an authorization authority, and must not display fabricated operational
data. The frontend also hosts a public landing page and a WebSocket event stream
while the backend API sits behind a separate origin in development/container
deployments.

## Decision

- Use Next.js App Router with a public landing page `/`, `/login`, and console
  routes under the authenticated shell. Data-bearing pages use server wrapper
  components (`instant = false`) around client view components that render
  loading, empty, success and error states.
- Browser login goes to the Next-owned route `POST /api/auth/login`. That route
  forwards `{email, password}` to `${BACKEND_URL}/api/v1/auth/login`, receives the
  backend JWT, sets it in an **HttpOnly, SameSite=Lax, path=/, Secure in production**
  cookie named `mcpguard_access_token` with max-age from `expires_in`, and returns
  only `{user, expires_in}` to the browser. Browser JavaScript never reads the JWT.
  `POST /api/auth/logout` calls backend logout (best-effort) and clears the cookie.
- Browser API calls go through `frontend/app/api/proxy/[...path]/route.ts`, which
  URL-encodes each path segment, forwards to
  `${BACKEND_URL}/api/v1/<encoded path>` including query string, strips
  hop-by-hop headers and forces `accept-encoding: identity`; on backend
  unreachable/error it returns a clear error (including `503` when unreachable).
  Only Next-owned auth/proxy routes live under the frontend `/api/*` namespace.
- `frontend/proxy.ts` is a **fast redirect gate only**: it allows `/` and
  `/login`; redirects unauthenticated requests without the session cookie to
  `/login`; redirects an authenticated cookie holder from `/login` to `/overview`.
  It does not validate token signatures, expiry, roles or account state. FastAPI
  re-authenticates every API request and enforces RBAC/permissions server-side.
- WebSocket messages are delivered directly from the backend
  `/ws/security-events` using a short-lived, single-use ticket obtained from the
  authenticated API (`POST /api/v1/auth/ws-ticket`, called through the proxy);
  origin is checked against `CORS_ORIGINS` and tickets are consumed on connect.
- Enforce the data-origin rule in the UI:
  - **live** operational pages (overview, live traffic, servers, policies,
    approvals, incidents, audit, reports, models, settings) show database-backed
    evidence from real traffic/actions;
  - Security Lab / Research Analytics are explicitly labelled `security_lab`
    synthetic data and never create live events or WebSocket broadcasts;
  - Evaluation Lab is labelled `evaluation` authored benchmark data;
  - views do not embed fabricated fallback datasets when the API is empty or
    errors; they render empty/error states and rely on the backend as source of
    truth.
- Deployment wiring: `BACKEND_URL` is runtime server-side; `NEXT_PUBLIC_*` values
  (`NEXT_PUBLIC_BACKEND_URL`, `NEXT_PUBLIC_WS_URL`, optional
  `NEXT_PUBLIC_GITHUB_URL`) are compiled at build time and require a frontend
  rebuild to change.

## Consequences

- XSS cannot read the session JWT directly, and the browser needs only the
  frontend origin for REST calls. The proxy is still an authenticated-data path,
  so it must not be treated as a cache or a public data source.
- The cookie-presence redirect is deliberately not security; clearing cookies or
  forging a cookie value only affects navigation, while API calls still fail with
  `401`/`403` from FastAPI. Route protection must stay in backend dependencies.
- `SameSite=Lax` blocks cross-site cookies on POST, so no separate CSRF token is
  implemented. Do not weaken cookie settings or add cross-origin state-changing
  routes without adding CSRF protection. No CSP/HSTS header is set by the app;
  configure them at the reverse proxy after testing.
- Public URLs are build-time values; changing API/WS origins requires a rebuild
  and redeploy (or runtime config injection, not implemented).
- The frontend can be replicated independently, but session state remains
  backend-validated and backend is single-process.
- Client-only rendering through the proxy keeps the backend API contract in one
  place; page code must continue to distinguish live vs synthetic origins.

## Alternatives considered

- **Store JWT in localStorage and call backend directly.** Rejected: XSS token
  theft, CORS complexity and credential exposure to browser scripts.
- **Have Next.js validate JWTs and enforce RBAC.** Rejected: duplicates the
  backend security boundary and risks drift; FastAPI remains authoritative.
- **Use Next server components to query the database directly.** Rejected:
  duplicates domain logic, bypasses backend RBAC/audit and couples deployments.
- **Mock data for empty pages.** Rejected: violates the no-fabricated-data
  requirement and makes operational views untrustworthy.

## Evidence

- `frontend/app/api/auth/login/route.ts`, `logout/route.ts`.
- `frontend/app/api/proxy/[...path]/route.ts`.
- `frontend/proxy.ts` (public paths and cookie-presence redirect).
- `frontend/lib/api.ts`, `frontend/lib/auth-context.tsx`, WebSocket provider and
  page/view components.
- `frontend/__tests__/` (11 files / 92 tests) and `frontend/e2e/` (4 specs /
  23 tests) cover auth/public flows, live pages, evaluation, graph and behavior.
- [`../VERIFICATION.md`](../VERIFICATION.md) frontend verification record.
