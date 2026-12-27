import crypto from "crypto";
import dns from "dns/promises";
import net from "net";
import type { NextRequest } from "next/server";
import { eq } from "drizzle-orm";
import { getDb } from "@/db";
import { rateLimits } from "@/db/schema";

/**
 * Allows only safe http/https URLs (blocks javascript:, data:, vbscript:, file:).
 */
export function sanitizeUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Extracts a privacy-preserving SHA-256 hash of the caller IP for rate limiting.
 */
export function getClientIpHash(request: NextRequest): string {
  const realIp = request.headers.get("x-real-ip")?.trim();
  const fwd = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  const raw = realIp || fwd || "unknown";
  return crypto.createHash("sha256").update(raw).digest("hex").slice(0, 24);
}

/**
 * Verifies same-origin for browser state-changing requests (defense-in-depth with SameSite=Lax).
 */
export function verifyCsrfOrigin(request: NextRequest): { ok: boolean; reason?: string } {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return { ok: true };
  }

  const fetchSite = request.headers.get("sec-fetch-site")?.toLowerCase();
  if (fetchSite === "cross-site") {
    return { ok: false, reason: "Cross-site request blocked" };
  }

  const origin = request.headers.get("origin");
  const referer = request.headers.get("referer");
  const sourceHeader = origin || referer;
  if (!sourceHeader) {
    // Non-browser API clients omit Origin/Referer; browsers always attach them on cross-origin mutations.
    return { ok: true };
  }

  try {
    const sourceHost = new URL(sourceHeader).host.toLowerCase();
    const fwdHost = request.headers
      .get("x-forwarded-host")
      ?.split(",")[0]
      ?.trim()
      .toLowerCase();
    const host = request.headers.get("host")?.trim().toLowerCase();
    const configuredOrigin = process.env.APP_ORIGIN?.trim();
    const configuredHost = configuredOrigin ? new URL(configuredOrigin).host.toLowerCase() : null;

    if (
      (fwdHost && sourceHost === fwdHost) ||
      (host && sourceHost === host) ||
      (configuredHost && sourceHost === configuredHost)
    ) {
      return { ok: true };
    }
    return { ok: false, reason: "Invalid request origin" };
  } catch {
    return { ok: false, reason: "Malformed origin header" };
  }
}

export function isSecureRequest(request: NextRequest): boolean {
  const proto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim();
  if (proto === "https") return true;
  if (proto === "http") return false;
  return request.url.startsWith("https://");
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
  locked: boolean;
}

/**
 * Postgres-backed rate limiter with optional lockout (persists across Vercel serverless instances).
 */
export async function checkRateLimit(params: {
  key: string;
  maxRequests: number;
  windowMs: number;
  lockoutMs?: number;
  increment?: boolean;
}): Promise<RateLimitResult> {
  const { key, maxRequests, windowMs, lockoutMs = 0, increment = true } = params;
  const db = await getDb();
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();

  const rows = await db
    .select()
    .from(rateLimits)
    .where(eq(rateLimits.key, key))
    .limit(1);
  const existing = rows[0];

  // Active lockout check
  if (existing?.lockedUntil) {
    const lockedUntilMs = new Date(existing.lockedUntil).getTime();
    if (lockedUntilMs > nowMs) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec: Math.max(1, Math.ceil((lockedUntilMs - nowMs) / 1000)),
        locked: true,
      };
    }
  }

  const windowExpired =
    !existing || nowMs - new Date(existing.windowStart).getTime() >= windowMs;
  const baseCount = windowExpired ? 0 : existing.count;
  const nextCount = increment ? baseCount + 1 : baseCount;
  const nextWindowStart = windowExpired ? nowIso : existing.windowStart;

  if (increment) {
    let lockedUntil: string | null = null;
    if (nextCount > maxRequests && lockoutMs > 0) {
      // Progressive lockout: doubles after threshold breaches up to 4x base lockout
      const overage = Math.min(4, Math.max(1, nextCount - maxRequests));
      lockedUntil = new Date(nowMs + lockoutMs * overage).toISOString();
    }

    await db
      .insert(rateLimits)
      .values({
        key,
        count: nextCount,
        windowStart: nextWindowStart,
        lockedUntil,
        updatedAt: nowIso,
      })
      .onConflictDoUpdate({
        target: rateLimits.key,
        set: {
          count: nextCount,
          windowStart: nextWindowStart,
          lockedUntil,
          updatedAt: nowIso,
        },
      });

    if (nextCount > maxRequests) {
      const retryMs = lockedUntil
        ? new Date(lockedUntil).getTime() - nowMs
        : Math.max(1000, new Date(nextWindowStart).getTime() + windowMs - nowMs);
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec: Math.max(1, Math.ceil(retryMs / 1000)),
        locked: Boolean(lockedUntil),
      };
    }
  } else if (baseCount >= maxRequests) {
    const retryMs = Math.max(
      1000,
      new Date(existing!.windowStart).getTime() + windowMs - nowMs
    );
    return {
      allowed: false,
      remaining: 0,
      retryAfterSec: Math.max(1, Math.ceil(retryMs / 1000)),
      locked: false,
    };
  }

  return {
    allowed: true,
    remaining: Math.max(0, maxRequests - nextCount),
    retryAfterSec: 0,
    locked: false,
  };
}

export async function resetRateLimit(key: string): Promise<void> {
  const db = await getDb();
  await db.delete(rateLimits).where(eq(rateLimits.key, key));
}

/**
 * Logs full error server-side and returns a generic message to clients so stack traces
 * or SQL details never leak to attackers.
 */
export function safeErrorMessage(err: unknown, fallback: string): string {
  if (err && typeof err === "object" && "issues" in err) {
    // Zod validation error: safe to return generic invalid input message
    return "Invalid request payload";
  }
  console.error(`[CVEPatchRadar] ${fallback}:`, err);
  return fallback;
}

function isPrivateOrReservedIp(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local & cloud metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // carrier-grade NAT
    if (a >= 224) return true; // multicast/reserved
    return false;
  }
  if (family === 6) {
    const lower = ip.toLowerCase();
    if (lower === "::" || lower === "::1") return true;
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // unique local
    if (lower.startsWith("fe80")) return true; // link-local
    if (lower.startsWith("::ffff:")) {
      return isPrivateOrReservedIp(lower.slice(7));
    }
    return false;
  }
  return true;
}

/**
 * SSRF guard for outbound server-side fetches (webhooks & custom AI endpoints).
 * Resolves ALL DNS records and rejects private/loopback/link-local/metadata IPs.
 */
export async function assertSafeOutboundUrl(
  raw: string,
  options?: { allowLocalHttp?: boolean }
): Promise<{ ok: true; url: string } | { ok: false; reason: string }> {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return { ok: false, reason: "Invalid URL" };
  }

  const allowLocal = Boolean(options?.allowLocalHttp) && !process.env.VERCEL;
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();

  if (parsed.protocol !== "https:") {
    if (!(allowLocal && parsed.protocol === "http:")) {
      return { ok: false, reason: "Outbound URL must use https://" };
    }
  }

  if (allowLocal) {
    // Explicitly permitted local Docker/Ollama endpoint outside Vercel
    return { ok: true, url: parsed.toString() };
  }

  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    return { ok: false, reason: "Local or internal hostnames are blocked" };
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      return { ok: false, reason: "Private or reserved IP addresses are blocked" };
    }
    return { ok: true, url: parsed.toString() };
  }

  try {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    if (records.length === 0) {
      return { ok: false, reason: "Unable to resolve outbound host" };
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return { ok: false, reason: "Resolved host points to a private or reserved IP" };
      }
    }
    return { ok: true, url: parsed.toString() };
  } catch {
    return { ok: false, reason: "DNS lookup failed for outbound host" };
  }
}
