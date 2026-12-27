import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { getDb } from "@/db";
import { users, sessions } from "@/db/schema";
import {
  hashPassword,
  requireAuthenticated,
  SESSION_COOKIE_NAME,
  verifyPassword,
} from "@/lib/auth";
import { decryptTotpSecret, verifyTotpCode } from "@/lib/totp";
import { EMAIL_OTP_MAX_ATTEMPTS, verifyEmailOtpHash } from "@/lib/email";
import {
  checkRateLimit,
  getClientIpHash,
  isSecureRequest,
  resetRateLimit,
  safeErrorMessage,
} from "@/lib/security";

const ChangePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(128),
  newPassword: z.string().min(12, "New password must be at least 12 characters.").max(128),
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
  const rlKey = `pwchange:${auth.user.id}:${ipHash}`;
  const rl = await checkRateLimit({
    key: rlKey,
    maxRequests: 5,
    windowMs: FIFTEEN_MIN_MS,
    lockoutMs: FIFTEEN_MIN_MS,
  });
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many password change attempts. Try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  try {
    const body = await request.json();
    const { currentPassword, newPassword, totpCode, emailOtpCode } = ChangePasswordSchema.parse(body);

    const db = await getDb();
    const rows = await db
      .select()
      .from(users)
      .where(eq(users.id, auth.user.id))
      .limit(1);
    const user = rows[0];
    if (!user) {
      return NextResponse.json({ error: "Account not found." }, { status: 404 });
    }

    const hasAny2fa = Boolean(user.totpEnabled || user.adminEmail);
    if (!hasAny2fa) {
      return NextResponse.json(
        { error: "Enable 2FA (Authenticator App or verified Recovery Email) first before changing your admin password." },
        { status: 400 }
      );
    }

    if (!verifyPassword(currentPassword, user.passwordHash)) {
      return NextResponse.json(
        { error: "Current password is incorrect." },
        { status: 401 }
      );
    }

    if (newPassword === currentPassword) {
      return NextResponse.json(
        { error: "New password must be different from your current password." },
        { status: 400 }
      );
    }

    const useEmail = Boolean(emailOtpCode?.trim());
    let nextLastStep = user.totpLastStep;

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
      if (!user.totpEnabled || !user.totpSecretEnc) {
        return NextResponse.json(
          { error: "Authenticator 2FA is not enabled. Use Email Code instead." },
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
      if (!check.valid || check.step === null) {
        return NextResponse.json(
          { error: "Invalid or already-used 6-digit authenticator code." },
          { status: 401 }
        );
      }
      nextLastStep = check.step;
    }

    await db
      .update(users)
      .set({
        passwordHash: hashPassword(newPassword),
        totpLastStep: nextLastStep,
        ...(useEmail
          ? { emailOtpHash: null, emailOtpExpiresAt: null, emailOtpAttempts: 0 }
          : {}),
      })
      .where(eq(users.id, user.id));

    // Invalidate all existing sessions so the admin signs back in with the new password + 2FA
    await db.delete(sessions).where(eq(sessions.userId, user.id));
    await resetRateLimit(rlKey);

    const res = NextResponse.json({ ok: true, requireRelogin: true });
    res.cookies.set(SESSION_COOKIE_NAME, "", {
      httpOnly: true,
      secure: isSecureRequest(request),
      sameSite: "lax",
      path: "/",
      maxAge: 0,
    });
    return res;
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Unable to change password") },
      { status: 400 }
    );
  }
}
