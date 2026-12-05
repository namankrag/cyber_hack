import { NextResponse } from "next/server";
import {
  SESSION_TTL_SECONDS,
  adminPasswordConfigured,
  sessionFor,
} from "@/app/api/_lib/proxy-auth";
import { idleTimeoutSeconds } from "@/app/api/_lib/sessions";

export const runtime = "nodejs";

/** Read-only session state. No secrets included. */
export async function GET(request: Request) {
  const session = sessionFor(request);
  return NextResponse.json(
    {
      // `authenticated` keeps its old meaning: an ADMIN session.
      authenticated: session?.role === "admin",
      signed_in: Boolean(session),
      role: session?.role ?? null,
      expires_at: session?.expiresAt ?? null,
      idle_expires_at: session?.idleExpiresAt ?? null,
      ttl_seconds: SESSION_TTL_SECONDS,
      idle_timeout_seconds: idleTimeoutSeconds(),
      mode: adminPasswordConfigured() ? "password" : "unconfigured",
    },
    { headers: { "Cache-Control": "no-store" } },
  );
}
