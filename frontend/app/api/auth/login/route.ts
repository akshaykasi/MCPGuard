import { NextRequest, NextResponse } from "next/server";

const BACKEND_URL = (process.env.BACKEND_URL || "http://127.0.0.1:8000").replace(/\/$/, "");
const SESSION_COOKIE = "mcpguard_access_token";

export async function POST(request: NextRequest) {
  let body: { email?: unknown; password?: unknown };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ detail: "Invalid request body." }, { status: 400 });
  }
  if (typeof body.email !== "string" || typeof body.password !== "string") {
    return NextResponse.json({ detail: "Email and password are required." }, { status: 400 });
  }

  let upstream: Response;
  try {
    upstream = await fetch(`${BACKEND_URL}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ email: body.email, password: body.password }),
      cache: "no-store",
    });
  } catch {
    return NextResponse.json(
      { detail: "MCPGuard API is unreachable. Start the FastAPI backend and try again." },
      { status: 503 },
    );
  }

  const payload = await upstream.json().catch(() => null);
  if (!upstream.ok) {
    return NextResponse.json(
      { detail: payload?.detail || "Authentication failed." },
      { status: upstream.status },
    );
  }

  const token = payload?.access_token;
  const expiresIn = Number(payload?.expires_in || 0);
  if (typeof token !== "string" || !token) {
    return NextResponse.json({ detail: "Authentication response was incomplete." }, { status: 502 });
  }

  const response = NextResponse.json({
    user: payload.user,
    expires_in: expiresIn,
  });
  response.cookies.set(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: expiresIn || 60 * 60 * 8,
  });
  response.headers.set("Cache-Control", "no-store");
  return response;
}
