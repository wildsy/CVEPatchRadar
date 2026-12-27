import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { getDb } from "@/db";
import { users } from "@/db/schema";
import { requireAuthenticated, verifyPassword } from "@/lib/auth";
import { decryptTotpSecret, verifyTotpCode } from "@/lib/totp";
import { EMAIL_OTP_MAX_ATTEMPTS, verifyEmailOtpHash } from "@/lib/email";
import {
  checkRateLimit,
  getClientIpHash,
  resetRateLimit,
  safeErrorMessage,
} from "@/lib/security";

const DisableSchema = z.object({
  currentPassword: z.string().min(1).max(128),
  totpCode: z.string().max(12).optional(),
  emailOtpCode: z.string().max(12).optional(),
});

const FIFTEEN_MIN_MS = 15 * 60 * 1000;

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;
  if (!auth.user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ipHash = getClientIpHash(request);
  const rlKey = `2fa:disable:${auth.user.id}:${ipHash}`;
  const rl = await checkRateLimit({
    key: rlKey,
    maxRequests: 5,
    windowMs: FIFTEEN_MIN_MS,
    lockoutMs: FIFTEEN_MIN_MS,
  });
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many attempts. Try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  try {
    const body = await request.json();
    const { currentPassword, totpCode, emailOtpCode } = DisableSchema.parse(body);

    const db = await getDb();
    const rows = await db
      .select()
      .from(users)
      .where(eq(users.id, auth.user.id))
      .limit(1);
    const user = rows[0];
    if (!user || !verifyPassword(currentPassword, user.passwordHash)) {
      return NextResponse.json(
        { error: "Current password is incorrect." },
        { status: 401 }
      );
    }

    if (!user.totpEnabled || !user.totpSecretEnc) {
      return NextResponse.json(
        { error: "2FA is not currently enabled." },
        { status: 400 }
      );
    }

    const useEmail = Boolean(emailOtpCode?.trim());
    if (useEmail) {
      if (!user.adminEmail) {
        return NextResponse.json(
          { error: "No verified recovery email is configured." },
          { status: 400 }
        );
      }
      if (user.emailOtpAttempts >= EMAIL_OTP_MAX_ATTEMPTS) {
        await db
          .update(users)
          .set({ emailOtpHash: null, emailOtpExpiresAt: null, emailOtpAttempts: 0 })
          .where(eq(users.id, user.id));
        return NextResponse.json(
          { error: "Too many wrong email codes. Request a new code." },
          { status: 401 }
        );
      }
      const okEmail = verifyEmailOtpHash(
        user.id,
        emailOtpCode!,
        user.emailOtpHash,
        user.emailOtpExpiresAt
      );
      if (!okEmail) {
        await db
          .update(users)
          .set({ emailOtpAttempts: user.emailOtpAttempts + 1 })
          .where(eq(users.id, user.id));
        return NextResponse.json(
          { error: "Invalid or expired 6-digit email code." },
          { status: 401 }
        );
      }
    } else {
      if (!totpCode?.trim()) {
        return NextResponse.json(
          { error: "Enter a 6-digit authenticator code or email code." },
          { status: 400 }
        );
      }
      const secret = decryptTotpSecret(user.totpSecretEnc);
      if (!secret) {
        return NextResponse.json(
          { error: "Stored 2FA secret could not be decrypted." },
          { status: 500 }
        );
      }
      const check = verifyTotpCode(secret, totpCode, user.totpLastStep);
      if (!check.valid) {
        return NextResponse.json(
          { error: "Invalid or already-used 6-digit authenticator code." },
          { status: 401 }
        );
      }
    }

    await db
      .update(users)
      .set({
        totpEnabled: false,
        totpSecretEnc: null,
        totpPendingEnc: null,
        totpLastStep: null,
        emailOtpHash: null,
        emailOtpExpiresAt: null,
        emailOtpAttempts: 0,
      })
      .where(eq(users.id, user.id));

    await resetRateLimit(rlKey);
    return NextResponse.json({ ok: true, totpEnabled: false });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Unable to disable 2FA") },
      { status: 400 }
    );
  }
}
