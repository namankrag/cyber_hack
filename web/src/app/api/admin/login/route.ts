import { NextResponse } from "next/server";
import {
  MAX_PROXY_BODY_BYTES,
  MIN_PASSWORD_LENGTH,
  adminPasswordConfigured,
  buildSessionCookie,
  clientIp,
  csrfFailure,
  declaredBodyTooLarge,
  jsonContentFailure,
  loginThrottled,
  noteLoginFailure,
  noteLoginSuccess,
  roleForPassword,
  startSession,
} from "@/app/api/_lib/proxy-auth";

export const runtime = "nodejs";

/**
 * Server-side login. ADMIN_PASSWORD grants an admin session, the optional
 * OPERATOR_PASSWORD a read-only operator session. Each login gets its own
 * random token stored server-side (never a deterministic HMAC); gateway keys
 * are never sent to the browser.
 */
export async function POST(request: Request) {
  const csrf = csrfFailure(request);
  if (csrf) return csrf;

  if (declaredBodyTooLarge(request)) {
    return NextResponse.json(
      { detail: "Request body exceeds the 64KB proxy limit." },
      { status: 413 },
    );
  }
  const buffer = await request.arrayBuffer();
  if (buffer.byteLength > MAX_PROXY_BODY_BYTES) {
    return NextResponse.json(
      { detail: "Request body exceeds the 64KB proxy limit." },
      { status: 413 },
    );
  }
  const jsonError = jsonContentFailure(request, buffer.byteLength);
  if (jsonError) return jsonError;

  if (!adminPasswordConfigured()) {
    return NextResponse.json(
      {
        detail: `Admin login is not configured: set ADMIN_PASSWORD (at least ${MIN_PASSWORD_LENGTH} characters) on the web server.`,
      },
      { status: 503 },
    );
  }

  let password: unknown;
  try {
    const text = buffer.byteLength > 0 ? Buffer.from(buffer).toString("utf8") : "{}";
    password = (JSON.parse(text) as { password?: unknown }).password;
  } catch {
    return NextResponse.json({ detail: "Request body must be valid JSON." }, { status: 400 });
  }

  const bucket = clientIp(request);
  if (loginThrottled(bucket)) {
    return NextResponse.json(
      { detail: "Too many failed sign-in attempts. Try again in a few minutes." },
      { status: 429 },
    );
  }

  const role = roleForPassword(password);
  if (!role) {
    noteLoginFailure(bucket);
    return NextResponse.json({ detail: "Invalid password." }, { status: 401 });
  }

  noteLoginSuccess(bucket);
  const response = NextResponse.json({ authenticated: true, role });
  response.headers.set("Set-Cookie", buildSessionCookie(startSession(role)));
  return response;
}
