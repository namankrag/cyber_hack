/**
 * Server-side session store (C7/M6/M15).
 *
 * Sessions are random 256-bit tokens; only their SHA-256 is stored, in a
 * JSON file that survives a web restart (ASG_SESSION_STORE, default
 * .data/sessions.json under the web working directory). Logout deletes the
 * entry, so a logged-out token can never become valid again. Each login gets
 * its own token; sessions slide with activity and expire after an idle
 * timeout and an absolute lifetime.
 *
 * The same file holds the login-failure throttle, so it also survives
 * restarts (M11).
 *
 * shortcut: single JSON file with atomic rename; several web instances must
 * share the file (one volume). A Redis-backed store is the upgrade path for
 * multi-host deployments.
 */

import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

export type SessionRole = "operator" | "admin";

interface SessionRecord {
  role: SessionRole;
  created: number;
  last: number;
  exp: number;
}

interface StoreShape {
  sessions: Record<string, SessionRecord>;
  failures: Record<string, { windowStart: number; count: number }>;
}

export const SESSION_TTL_SECONDS = 8 * 60 * 60;

function numberEnv(name: string, fallback: number): number {
  const raw = (process.env[name] || "").trim();
  if (!raw) return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(`${name}=${JSON.stringify(raw)} must be a positive number of seconds`);
  }
  return value;
}

export function idleTimeoutSeconds(): number {
  return numberEnv("ASG_SESSION_IDLE_SECONDS", 30 * 60);
}

function storePath(): string {
  return process.env.ASG_SESSION_STORE || join(process.cwd(), ".data", "sessions.json");
}

function load(): StoreShape {
  try {
    const parsed = JSON.parse(readFileSync(/*turbopackIgnore: true*/ storePath(), "utf8")) as Partial<StoreShape>;
    return { sessions: parsed.sessions || {}, failures: parsed.failures || {} };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return { sessions: {}, failures: {} };
    // A corrupt store must not silently log everyone in or out: fail loudly.
    throw new Error(`session store ${storePath()} is unreadable: ${(error as Error).message}`);
  }
}

function save(store: StoreShape): void {
  const path = storePath();
  mkdirSync(/*turbopackIgnore: true*/ dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(/*turbopackIgnore: true*/ tmp, JSON.stringify(store), { mode: 0o600 });
  renameSync(/*turbopackIgnore: true*/ tmp, path);
}

function hashToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

function prune(store: StoreShape, nowSec: number): void {
  const idle = idleTimeoutSeconds();
  for (const [key, rec] of Object.entries(store.sessions)) {
    if (rec.exp <= nowSec || rec.last + idle <= nowSec) delete store.sessions[key];
  }
}

export function createSession(role: SessionRole, nowSec = Math.floor(Date.now() / 1000)): string {
  const token = randomBytes(32).toString("base64url");
  const store = load();
  prune(store, nowSec);
  store.sessions[hashToken(token)] = {
    role,
    created: nowSec,
    last: nowSec,
    exp: nowSec + SESSION_TTL_SECONDS,
  };
  save(store);
  return token;
}

export interface SessionView {
  role: SessionRole;
  expiresAt: number;
  idleExpiresAt: number;
}

/** Valid session for this token, or null. Slides the idle window. */
export function readSession(token: string | null, nowSec = Math.floor(Date.now() / 1000)): SessionView | null {
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const store = load();
  const key = hashToken(token);
  const rec = store.sessions[key];
  if (!rec) return null;
  const idle = idleTimeoutSeconds();
  if (rec.exp <= nowSec || rec.last + idle <= nowSec) {
    delete store.sessions[key];
    save(store);
    return null;
  }
  if (nowSec - rec.last >= 30) {
    // Sliding refresh, written at most every 30 s per session.
    rec.last = nowSec;
    save(store);
  }
  return { role: rec.role, expiresAt: rec.exp, idleExpiresAt: rec.last + idle };
}

export function destroySession(token: string | null): void {
  if (!token) return;
  const store = load();
  const key = hashToken(token);
  if (key in store.sessions) {
    delete store.sessions[key];
    save(store);
  }
}

const LOGIN_WINDOW_SECONDS = 10 * 60;
const LOGIN_MAX_FAILURES = 10;

export function loginThrottled(bucket: string, nowSec = Math.floor(Date.now() / 1000)): boolean {
  const entry = load().failures[bucket];
  return Boolean(entry && nowSec - entry.windowStart < LOGIN_WINDOW_SECONDS && entry.count >= LOGIN_MAX_FAILURES);
}

export function noteLoginFailure(bucket: string, nowSec = Math.floor(Date.now() / 1000)): void {
  const store = load();
  const entry = store.failures[bucket];
  if (!entry || nowSec - entry.windowStart >= LOGIN_WINDOW_SECONDS) {
    store.failures[bucket] = { windowStart: nowSec, count: 1 };
  } else {
    entry.count += 1;
  }
  const keys = Object.keys(store.failures);
  if (keys.length > 1024) for (const k of keys.slice(0, keys.length - 1024)) delete store.failures[k];
  save(store);
}

export function noteLoginSuccess(bucket: string): void {
  const store = load();
  if (bucket in store.failures) {
    delete store.failures[bucket];
    save(store);
  }
}
