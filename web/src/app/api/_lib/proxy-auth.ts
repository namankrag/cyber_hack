/**
 * Server-only helpers for the /api proxy and the admin session routes.
 *
 * Never import this module from a client component: it reads server-side
 * secrets (ADMIN_PASSWORD, ADMIN_KEY) from the process environment.
 */

import { createHash, timingSafeEqual } from "node:crypto";
import { NextResponse } from "next/server";
import {
  SESSION_TTL_SECONDS,
  createSession,
  destroySession,
  loginThrottled as storeLoginThrottled,
  noteLoginFailure as storeNoteLoginFailure,
  noteLoginSuccess as storeNoteLoginSuccess,
  readSession,
  type SessionRole,
  type SessionView,
} from "./sessions";

export { SESSION_TTL_SECONDS };
export type { SessionRole, SessionView };

/**
 * Gateway URL. In production it must be set explicitly (M93): silently
 * defaulting to loopback inside a web container makes every call fail.
 * instrumentation.ts refuses to start a production server without it.
 */
export const GATEWAY = withScheme(
  process.env.AGENTSHIELD_API_URL ||
  (process.env.NODE_ENV === "production" ? "" : "http://127.0.0.1:8000"),
).replace(/\/+$/, "");

/** Accepts a URL or a private-network "host:port" (Render's hostport). */
function withScheme(value: string): string {
  return !value || /^https?:\/\//.test(value) ? value : `http://${value}`;
}
export const API_KEY = process.env.AGENTSHIELD_API_KEY || "";
export const ADMIN_KEY = process.env.AGENTSHIELD_ADMIN_KEY || "";

export const ADMIN_SESSION_COOKIE = "asg_admin";
export const MAX_PROXY_BODY_BYTES = 64 * 1024;
/** Minimum ADMIN_PASSWORD / OPERATOR_PASSWORD length (M6). */
export const MIN_PASSWORD_LENGTH = 16;

/**
 * The Document Lab upload is the one route that carries a whole file (a
 * base64 PDF up to 2MB). It gets its own explicit budget and a longer
 * upstream timeout (the first PatchProof run takes several seconds); every
 * other route keeps the 64KB / 12s defaults.
 */
const DOCUMENT_ANALYZE_ROUTE = "v1/document/analyze";
export const MAX_DOCUMENT_BODY_BYTES = 3 * 1024 * 1024;

export function maxBodyBytesFor(joinedPath: string): number {
  return joinedPath === DOCUMENT_ANALYZE_ROUTE ? MAX_DOCUMENT_BODY_BYTES : MAX_PROXY_BODY_BYTES;
}

export function upstreamTimeoutMsFor(joinedPath: string): number {
  // Cold Document Lab runs measured 14-179 s (C19): 300 s covers the worst
  // observed. A cold demo reset re-embeds the corpus (M71).
  if (joinedPath === DOCUMENT_ANALYZE_ROUTE) return 300_000;
  if (joinedPath === "v1/admin/reset") return 120_000;
  return 12_000;
}

export const ADMIN_REQUIRED_DETAIL =
  "Administrator login required. Sign in on the Settings page with the admin password, then retry.";

const PRIVILEGED_PREFIXES = ["v1/admin", "v1/approvals", "v1/redteam", "v1/policy/preview"];

/**
 * Routes usable without any session: liveness and the public decision demo
 * on the homepage. Every other route needs an operator or admin session
 * (M10): the proxy attaches a server-held key, so it must never become an
 * anonymous read path into the audit trail.
 */
const PUBLIC_ROUTES = new Set(["GET health", "GET ready", "POST v1/check"]);

export function isPublicRoute(method: string, joinedPath: string): boolean {
  return PUBLIC_ROUTES.has(`${method.toUpperCase()} ${joinedPath}`);
}

/**
 * Exact method + route allowlist. No prefix matching: a request is forwarded
 * only when both the method and the full path match an entry below (or the
 * single dynamic approvals decision route handled in matchRoute).
 */
const EXACT_ROUTES = new Set([
  "GET health",
  "GET ready",
  "POST v1/check",
  "GET v1/audit",
  "GET v1/enforce",
  "POST v1/admin/enforce",
  "POST v1/admin/reset",
  "GET v1/approvals",
  "GET v1/approvals/pending",
  "POST v1/approvals/decide",
  "GET v1/evidence",
  "GET v1/bench/latest",
  "GET v1/metrics",
  "GET v1/threats",
  "GET v1/policy",
  "POST v1/policy/preview",
  "GET v1/policy/history",
  "POST v1/admin/policy/publish",
  "POST v1/admin/policy/rollback",
  "GET v1/tools",
  "GET v1/agents",
  "GET v1/corpus",
  "GET v1/redteam/scenarios",
  "GET v1/redteam/history",
  "POST v1/redteam/run",
  "GET v1/evidence/reports",
  "GET v1/document/samples",
  "GET v1/document/status",
  "POST v1/admin/rerun/bench",
  "POST v1/admin/rerun/eval",
  "GET v1/rerun/bench",
  "GET v1/rerun/eval",
  "POST v1/document/analyze",
  "POST v1/mcp/demo",
  "POST v1/mcp/call",
  "POST v1/trust/demo",
  "GET v1/evidence/scorecard",
]);

const CALL_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

export function matchRoute(method: string, segments: string[]): boolean {
  const joined = segments.join("/");
  if (EXACT_ROUTES.has(`${method} ${joined}`)) return true;
  // Single dynamic route: POST /v1/approvals/{call_id}. "decide" and
  // "pending" are reserved words served by their own exact entries above.
  return (
    method === "POST" &&
    segments.length === 3 &&
    segments[0] === "v1" &&
    segments[1] === "approvals" &&
    segments[2] !== "decide" &&
    segments[2] !== "pending" &&
    CALL_ID_RE.test(segments[2])
  );
}

/** Reject paths carrying encoded slashes or backslashes (raw URL check). */
export function rawPathHasEncodedTraversal(rawPath: string): boolean {
  return /%2f|%5c/i.test(rawPath);
}

/** Reject traversal / empty / separator-bearing decoded segments. */
export function hasBadSegment(segments: string[]): boolean {
  return segments.some(
    (segment) =>
      segment === "" ||
      segment === "." ||
      segment === ".." ||
      segment.includes("/") ||
      segment.includes("\\"),
  );
}

export function isPrivileged(joinedPath: string, method = "GET"): boolean {
  // The approval queue (read and decide) and policy preview are admin-only
  // on the gateway too (C6/M14), so the proxy attaches the admin key.
  void method;
  return PRIVILEGED_PREFIXES.some(
    (prefix) => joinedPath === prefix || joinedPath.startsWith(`${prefix}/`),
  );
}

/**
 * Same-origin check for mutations. Origin (or Referer) must be present and
 * match this server's own origin (M12): a request carrying neither is
 * rejected, so SameSite=Lax is no longer the only line of defence.
 */
/**
 * The public origin of this site. Behind a hosting proxy request.url carries
 * the internal address, so prefer PUBLIC_ORIGIN, then the forwarded host.
 */
function expectedOrigin(request: Request): string {
  const configured = process.env.PUBLIC_ORIGIN;
  if (configured) return configured.replace(/\/+$/, "");
  const host = request.headers.get("x-forwarded-host") || request.headers.get("host");
  if (host) {
    const proto =
      request.headers.get("x-forwarded-proto") || new URL(request.url).protocol.replace(":", "");
    return `${proto.split(",")[0].trim()}://${host.split(",")[0].trim()}`;
  }
  return new URL(request.url).origin;
}

export function csrfFailure(request: Request): NextResponse | null {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return null;
  const expected = expectedOrigin(request);
  const origin = request.headers.get("origin");
  if (origin) {
    if (origin !== expected) {
      return NextResponse.json({ detail: "Cross-site request rejected." }, { status: 403 });
    }
    return null;
  }
  const referer = request.headers.get("referer");
  if (referer) {
    let parsed: URL;
    try {
      parsed = new URL(referer);
    } catch {
      return NextResponse.json({ detail: "Cross-site request rejected." }, { status: 403 });
    }
    if (parsed.origin !== expected) {
      return NextResponse.json({ detail: "Cross-site request rejected." }, { status: 403 });
    }
    return null;
  }
  return NextResponse.json(
    { detail: "Cross-site request rejected: Origin or Referer header required." },
    { status: 403 },
  );
}

/**
 * Mutations carrying a body must declare application/json. Empty-body
 * POSTs (for example /v1/admin/reset) carry no Content-Type and pass.
 */
export function jsonContentFailure(request: Request, bodyBytes: number): NextResponse | null {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return null;
  if (bodyBytes === 0) return null;
  const contentType = (request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    return NextResponse.json(
      { detail: "Mutating requests must use Content-Type: application/json." },
      { status: 415 },
    );
  }
  return null;
}

/** Pre-read body cap from the declared Content-Length, when present. */
export function declaredBodyTooLarge(
  request: Request,
  limit: number = MAX_PROXY_BODY_BYTES,
): boolean {
  const declared = request.headers.get("content-length");
  return declared !== null && /^\d+$/.test(declared.trim()) && Number(declared) > limit;
}

function adminPassword(): string {
  return process.env.ADMIN_PASSWORD || "";
}

function operatorPassword(): string {
  return process.env.OPERATOR_PASSWORD || "";
}

export function adminPasswordConfigured(): boolean {
  return adminPassword().length >= MIN_PASSWORD_LENGTH;
}

/** Startup validation (instrumentation.ts): short passwords never work. */
export function validateServerConfig(): string[] {
  const errors: string[] = [];
  for (const [name, value] of [
    ["ADMIN_PASSWORD", adminPassword()],
    ["OPERATOR_PASSWORD", operatorPassword()],
  ]) {
    if (value && value.length < MIN_PASSWORD_LENGTH) {
      errors.push(`${name} must be at least ${MIN_PASSWORD_LENGTH} characters`);
    }
  }
  if (process.env.NODE_ENV === "production" && !process.env.AGENTSHIELD_API_URL) {
    errors.push("AGENTSHIELD_API_URL must be set in production (no loopback default)");
  }
  if (adminPassword() && adminPassword() === operatorPassword()) {
    errors.push("OPERATOR_PASSWORD must differ from ADMIN_PASSWORD");
  }
  return errors;
}

function sameSecret(provided: string, expected: string): boolean {
  if (!expected || expected.length < MIN_PASSWORD_LENGTH) return false;
  const actual = createHash("sha256").update(provided, "utf8").digest();
  const wanted = createHash("sha256").update(expected, "utf8").digest();
  return timingSafeEqual(actual, wanted);
}

/** Which role a password grants, or null. */
export function roleForPassword(provided: unknown): SessionRole | null {
  if (typeof provided !== "string" || !provided) return null;
  if (sameSecret(provided, adminPassword())) return "admin";
  if (sameSecret(provided, operatorPassword())) return "operator";
  return null;
}

export function passwordOk(provided: unknown): boolean {
  return roleForPassword(provided) === "admin";
}

export function startSession(role: SessionRole): string {
  return createSession(role);
}

export function sessionFor(request: Request): SessionView | null {
  return readSession(getSessionToken(request));
}

/** True only for a live ADMIN session (privileged routes). */
export function verifySessionToken(token: string | null): boolean {
  return readSession(token)?.role === "admin";
}

export function revokeSessionToken(token: string | null): void {
  destroySession(token);
}

/**
 * Login throttling (M11). X-Forwarded-For is client-controlled, so it is
 * used only when ASG_TRUST_PROXY_HEADERS=1 says a trusted proxy in front
 * overwrites it; otherwise every failure counts against one global bucket
 * (there is one admin account). Persisted in the session store.
 */
export function clientIp(request: Request): string {
  if (process.env.ASG_TRUST_PROXY_HEADERS === "1") {
    const forwarded = request.headers.get("x-forwarded-for");
    const first = forwarded?.split(",").pop()?.trim();
    if (first) return first;
  }
  return "global";
}

export function loginThrottled(bucket: string): boolean {
  return storeLoginThrottled(bucket);
}

export function noteLoginFailure(bucket: string): void {
  storeNoteLoginFailure(bucket);
}

export function noteLoginSuccess(bucket: string): void {
  storeNoteLoginSuccess(bucket);
}

export function getSessionToken(request: Request): string | null {
  const header = request.headers.get("cookie");
  if (!header) return null;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    if (part.slice(0, index).trim() === ADMIN_SESSION_COOKIE) {
      const value = part.slice(index + 1).trim();
      return value || null;
    }
  }
  return null;
}

export function buildSessionCookie(token: string | null): string {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  if (!token) {
    return `${ADMIN_SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax${secure}; Max-Age=0`;
  }
  return `${ADMIN_SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax${secure}; Max-Age=${SESSION_TTL_SECONDS}`;
}
