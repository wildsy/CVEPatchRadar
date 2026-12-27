import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { getDb } from "@/db";
import { users } from "@/db/schema";
import { burnDummyPasswordCheck, verifyPassword } from "@/lib/auth";
import {
  generateEmailOtp,
  hashEmailOtp,
  isEmailConfigured,
  maskEmail,
  sendEmailOtp,
} from "@/lib/email";
import {
  checkRateLimit,
  getClientIpHash,
  safeErrorMessage,
  verifyCsrfOrigin,
} from "@/lib/security";

const SendLoginOtpSchema = z.object({
  username: z.string().min(1).max(64),
  password: z.string().min(1).max(128),
});

const FIFTEEN_MIN_MS = 15 * 60 * 1000;

/**
 * Sends a single-use 6-digit Email OTP fallback for login.
 * Strictly requires valid username + password so attackers cannot spam or probe emails.
 */
export async function POST(request: NextRequest) {
  const csrf = verifyCsrfOrigin(request);
  if (!csrf.ok) {
    return NextResponse.json({ error: csrf.reason || "Forbidden" }, { status: 403 });
  }

  try {
    const body = await request.json();
    const { username, password } = SendLoginOtpSchema.parse(body);
    const normalizedUser = username.trim().toLowerCase();
    const ipHash = getClientIpHash(request);

    const rl = await checkRateLimit({
      key: `emailotp:login:${ipHash}:${normalizedUser}`,
      maxRequests: 3,
      windowMs: FIFTEEN_MIN_MS,
      lockoutMs: FIFTEEN_MIN_MS,
    });
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Too many email codes requested. Wait a few minutes and retry." },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
      );
    }

    const db = await getDb();
    const rows = await db
      .select()
      .from(users)
      .where(eq(users.username, normalizedUser))
      .limit(1);
    const user = rows[0];

    const valid = user
      ? verifyPassword(password, user.passwordHash)
      : (burnDummyPasswordCheck(password), false);

    if (!user || !valid) {
      return NextResponse.json(
        { error: "Invalid username or password." },
        { status: 401 }
      );
    }

    if (!isEmailConfigured()) {
      return NextResponse.json(
        { error: "Email OTP fallback is not configured on this server." },
        { status: 400 }
      );
    }

    if (!user.adminEmail) {
      return NextResponse.json(
        { error: "No verified recovery email is configured for this account." },
        { status: 400 }
      );
    }

    const { code, expiresAt } = generateEmailOtp();
    const sent = await sendEmailOtp({
      to: user.adminEmail,
      code,
      purpose: "admin sign-in",
    });
    if (!sent.sent) {
      return NextResponse.json({ error: sent.reason }, { status: 502 });
    }

    await db
      .update(users)
      .set({
        emailOtpHash: hashEmailOtp(user.id, code),
        emailOtpExpiresAt: expiresAt,
        emailOtpAttempts: 0,
      })
      .where(eq(users.id, user.id));

    return NextResponse.json({
      ok: true,
      maskedEmail: maskEmail(user.adminEmail),
      message: `A 6-digit code was sent to ${maskEmail(user.adminEmail)}.`,
    });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Unable to send email code") },
      { status: 400 }
    );
  }
}
