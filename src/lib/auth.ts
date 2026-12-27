import crypto from "crypto";
import { cookies } from "next/headers";
import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { eq, gt, and, lt } from "drizzle-orm";
import { getDb, getAppSettings } from "@/db";
import { users, sessions } from "@/db/schema";
import { verifyCsrfOrigin } from "./security";

export const SESSION_COOKIE_NAME = "patchwatch_session";
const SESSION_TTL_DAYS = 7;

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split(":");
  if (parts.length !== 2) return false;
  const [salt, key] = parts;
  if (!salt || !key || !/^[0-9a-f]+$/i.test(key)) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, "hex");
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

/** Pre-computed dummy hash to keep login timing uniform when username is unknown */
const DUMMY_HASH =
  "00000000000000000000000000000000:" + "0".repeat(128);

export function burnDummyPasswordCheck(password: string): void {
  try {
    verifyPassword(password, DUMMY_HASH);
  } catch {
    // intentionally ignored
  }
}

function hashSessionToken(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

export interface AuthUser {
  id: string;
  username: string;
  displayName: string;
  role: "admin" | "analyst";
  totpEnabled: boolean;
  hasRecoveryEmail: boolean;
  recoveryEmailMasked: string | null;
}

export async function createSession(
  userId: string
): Promise<{ token: string; expiresAt: string }> {
  const db = await getDb();
  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashSessionToken(token);
  const now = new Date();
  const nowIso = now.toISOString();
  const expires = new Date(now.getTime() + SESSION_TTL_DAYS * 86400000);

  // Best-effort cleanup of expired sessions
  await db.delete(sessions).where(lt(sessions.expiresAt, nowIso));

  await db.insert(sessions).values({
    tokenHash,
    userId,
    expiresAt: expires.toISOString(),
    createdAt: nowIso,
  });
  return { token, expiresAt: expires.toISOString() };
}

export async function deleteSession(token: string): Promise<void> {
  const db = await getDb();
  await db
    .delete(sessions)
    .where(eq(sessions.tokenHash, hashSessionToken(token)));
}

export async function getCurrentUser(): Promise<AuthUser | null> {
  const cookieStore = await cookies();
  const token = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  if (!token || token.length < 32) return null;

  const db = await getDb();
  const nowIso = new Date().toISOString();
  const rows = await db
    .select({
      id: users.id,
      username: users.username,
      displayName: users.displayName,
      role: users.role,
      totpEnabled: users.totpEnabled,
      adminEmail: users.adminEmail,
    })
    .from(sessions)
    .innerJoin(users, eq(sessions.userId, users.id))
    .where(
      and(
        eq(sessions.tokenHash, hashSessionToken(token)),
        gt(sessions.expiresAt, nowIso)
      )
    )
    .limit(1);

  if (rows.length === 0) return null;
  const u = rows[0];
  const email = u.adminEmail?.trim() || null;
  const masked = email
    ? (() => {
        const [local, domain] = email.split("@");
        if (!local || !domain) return "***";
        return local.length <= 2
          ? `${local[0] ?? "*"}***@${domain}`
          : `${local[0]}***${local[local.length - 1]}@${domain}`;
      })()
    : null;
  return {
    id: u.id,
    username: u.username,
    displayName: u.displayName,
    role: u.role === "admin" ? "admin" : "analyst",
    totpEnabled: Boolean(u.totpEnabled),
    hasRecoveryEmail: Boolean(email),
    recoveryEmailMasked: masked,
  };
}

export async function hasAnyUsers(): Promise<boolean> {
  const db = await getDb();
  const rows = await db.select({ id: users.id }).from(users).limit(1);
  return rows.length > 0;
}

/**
 * In hybrid public showcase mode (default true), read-only advisory/report endpoints
 * stay public while mutations, notes, assets, sync, import, and settings require login.
 */
export function isPublicReadOnlyMode(): boolean {
  return process.env.PUBLIC_READ_ONLY !== "false";
}

export async function isAuthorizedRequest(): Promise<{
  allowed: boolean;
  user: AuthUser | null;
  authEnabled: boolean;
}> {
  const cfg = await getAppSettings();
  const user = await getCurrentUser();
  if (!cfg.authEnabled) {
    return { allowed: true, user, authEnabled: false };
  }
  return { allowed: Boolean(user), user, authEnabled: true };
}

/**
 * Enforces CSRF same-origin check + authenticated session (and optional admin role)
 * for all mutating or private endpoints.
 */
export async function requireAuthenticated(
  request: NextRequest,
  options?: { requireAdmin?: boolean }
): Promise<
  | { ok: true; user: AuthUser | null }
  | { ok: false; response: NextResponse }
> {
  const csrf = verifyCsrfOrigin(request);
  if (!csrf.ok) {
    return {
      ok: false,
      response: NextResponse.json(
        { error: csrf.reason || "Forbidden" },
        { status: 403 }
      ),
    };
  }

  const cfg = await getAppSettings();
  const user = await getCurrentUser();
  if (!cfg.authEnabled) {
    return { ok: true, user };
  }
  if (!user) {
    return {
      ok: false,
      response: NextResponse.json({ error: "Unauthorized" }, { status: 401 }),
    };
  }
  if (options?.requireAdmin && user.role !== "admin") {
    return {
      ok: false,
      response: NextResponse.json({ error: "Forbidden" }, { status: 403 }),
    };
  }
  return { ok: true, user };
}
