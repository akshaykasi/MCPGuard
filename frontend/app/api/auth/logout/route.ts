import { NextRequest, NextResponse } from "next/server";

const BACKEND_URL = (process.env.BACKEND_URL || "http://127.0.0.1:8000").replace(/\/$/, "");
const SESSION_COOKIE = "mcpguard_access_token";

export async function POST(request: NextRequest) {
  try {
    await fetch(`${BACKEND_URL}/api/v1/auth/logout`, {
      method: "POST",
      headers: {
        Accept: "application/json",
        cookie: request.headers.get("cookie") || "",
      },
      cache: "no-store",
      signal: AbortSignal.timeout(3000),
    });
  } catch {
    // Clearing the local session cookie is authoritative for this browser.
  }
  const response = NextResponse.json({ detail: "Signed out." });
  response.cookies.set(SESSION_COOKIE, "", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: 0,
  });
  response.headers.set("Cache-Control", "no-store");
  return response;
}
