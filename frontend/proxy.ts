import { NextRequest, NextResponse } from "next/server";

const SESSION_COOKIE = "mcpguard_access_token";

/** Routes that never require a session cookie. */
const PUBLIC_PATHS = new Set(["/", "/login"]);

/**
 * Fast route gate. It checks for the presence of the HttpOnly session cookie only;
 * token validity, account state and every action are enforced by FastAPI RBAC.
 */
export function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const hasSession = Boolean(request.cookies.get(SESSION_COOKIE)?.value);

  if (pathname === "/") {
    return NextResponse.next();
  }

  if (pathname === "/login") {
    if (hasSession) {
      return NextResponse.redirect(new URL("/overview", request.url));
    }
    return NextResponse.next();
  }

  if (!hasSession) {
    return NextResponse.redirect(new URL("/login", request.url));
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/((?!api|_next/static|_next/image|favicon.ico|.*\\..*).*)"],
};

export { PUBLIC_PATHS, SESSION_COOKIE };
