import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { getDb } from "@/db";
import { users } from "@/db/schema";
import {
  verifyPassword,
  burnDummyPasswordCheck,
  createSession,
  SESSION_COOKIE_NAME,
} from "@/lib/auth";
import {
  verifyCsrfOrigin,
  getClientIpHash,
  checkRateLimit,
  resetRateLimit,
  isSecureRequest,
  safeErrorMessage,
} from "@/lib/security";
import { decryptTotpSecret, verifyTotpCode } from "@/lib/totp";
import {
  EMAIL_OTP_MAX_ATTEMPTS,
  isEmailConfigured,
  maskEmail,
  verifyEmailOtpHash,
} from "@/lib/email";

const LoginSchema = z.object({
  username: z.string().min(1).max(64),
  password: z.string().min(1).max(128),
  totpCode: z.string().max(12).optional(),
  emailOtpCode: z.string().max(12).optional(),
});

const FIFTEEN_MIN_MS = 15 * 60 * 1000;

export async function POST(request: NextRequest) {
  const csrf = verifyCsrfOrigin(request);
  if (!csrf.ok) {
    return NextResponse.json({ error: csrf.reason || "Forbidden" }, { status: 403 });
  }

  try {
    const body = await request.json();
    const { username, password, totpCode, emailOtpCode } = LoginSchema.parse(body);
    const normalizedUser = username.trim().toLowerCase();
    const ipHash = getClientIpHash(request);

    const ipKey = `login:ip:${ipHash}`;
    const acctKey = `login:acct:${ipHash}:${normalizedUser}`;

    // Pre-check existing lockouts without incrementing yet
    const [ipCheck, acctCheck] = await Promise.all([
      checkRateLimit({ key: ipKey, maxRequests: 20, windowMs: FIFTEEN_MIN_MS, increment: false }),
      checkRateLimit({ key: acctKey, maxRequests: 5, windowMs: FIFTEEN_MIN_MS, increment: false }),
    ]);

    if (!ipCheck.allowed || !acctCheck.allowed) {
      const retryAfter = Math.max(ipCheck.retryAfterSec, acctCheck.retryAfterSec, 60);
      return NextResponse.json(
        { error: `Too many failed attempts. Try again in ${Math.ceil(retryAfter / 60)} minute(s).` },
        { status: 429, headers: { "Retry-After": String(retryAfter) } }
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
      const [ipFail, acctFail] = await Promise.all([
        checkRateLimit({
          key: ipKey,
          maxRequests: 20,
          windowMs: FIFTEEN_MIN_MS,
          lockoutMs: FIFTEEN_MIN_MS,
          increment: true,
        }),
        checkRateLimit({
          key: acctKey,
          maxRequests: 5,
          windowMs: FIFTEEN_MIN_MS,
          lockoutMs: FIFTEEN_MIN_MS,
          increment: true,
        }),
      ]);
      const retryAfter = Math.max(ipFail.retryAfterSec, acctFail.retryAfterSec);
      const status = !ipFail.allowed || !acctFail.allowed ? 429 : 401;
      return NextResponse.json(
        {
          error:
            status === 429
              ? `Account temporarily locked due to repeated failures. Retry in ${Math.ceil(retryAfter / 60)} minute(s).`
              : "Invalid username or password",
        },
        status === 429
          ? { status, headers: { "Retry-After": String(retryAfter) } }
          : { status }
      );
    }

    // Enforce 2FA (TOTP OR Email OTP fallback) on login when TOTP is enabled on the account
    if (user.totpEnabled && user.totpSecretEnc) {
      const emailOtpAvailable = Boolean(user.adminEmail && isEmailConfigured());
      const maskedEmail = user.adminEmail ? maskEmail(user.adminEmail) : null;
      const hasTotp = Boolean(totpCode?.trim());
      const hasEmailOtp = Boolean(emailOtpCode?.trim());

      if (!hasTotp && !hasEmailOtp) {
        return NextResponse.json(
          {
            error: "Enter your 6-digit authenticator code to continue.",
            requiresTotp: true,
            emailOtpAvailable,
            maskedEmail,
          },
          { status: 401 }
        );
      }

      if (hasEmailOtp) {
        if (user.emailOtpAttempts >= EMAIL_OTP_MAX_ATTEMPTS) {
          await db
            .update(users)
            .set({ emailOtpHash: null, emailOtpExpiresAt: null, emailOtpAttempts: 0 })
            .where(eq(users.id, user.id));
          return NextResponse.json(
            {
              error: "Too many wrong email codes. Request a new code.",
              requiresTotp: true,
              emailOtpAvailable,
              maskedEmail,
            },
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
          await Promise.all([
            db
              .update(users)
              .set({ emailOtpAttempts: user.emailOtpAttempts + 1 })
              .where(eq(users.id, user.id)),
            checkRateLimit({
              key: acctKey,
              maxRequests: 5,
              windowMs: FIFTEEN_MIN_MS,
              lockoutMs: FIFTEEN_MIN_MS,
              increment: true,
            }),
          ]);
          return NextResponse.json(
            {
              error: "Invalid or expired 6-digit email code.",
              requiresTotp: true,
              emailOtpAvailable,
              maskedEmail,
            },
            { status: 401 }
          );
        }
        // Single-use: wipe consumed OTP immediately
        await db
          .update(users)
          .set({ emailOtpHash: null, emailOtpExpiresAt: null, emailOtpAttempts: 0 })
          .where(eq(users.id, user.id));
      } else {
        const secret = decryptTotpSecret(user.totpSecretEnc);
        const check = secret
          ? verifyTotpCode(secret, totpCode!, user.totpLastStep)
          : { valid: false, step: null };
        if (!check.valid || check.step === null) {
          await checkRateLimit({
            key: acctKey,
            maxRequests: 5,
            windowMs: FIFTEEN_MIN_MS,
            lockoutMs: FIFTEEN_MIN_MS,
            increment: true,
          });
          return NextResponse.json(
            {
              error: "Invalid or already-used 6-digit authenticator code.",
              requiresTotp: true,
              emailOtpAvailable,
              maskedEmail,
            },
            { status: 401 }
          );
        }
        await db
          .update(users)
          .set({ totpLastStep: check.step })
          .where(eq(users.id, user.id));
      }
    }

    await resetRateLimit(acctKey);
    const { token, expiresAt } = await createSession(user.id);
    const res = NextResponse.json({
      ok: true,
      user: {
        id: user.id,
        username: user.username,
        displayName: user.displayName,
        role: user.role,
        totpEnabled: Boolean(user.totpEnabled),
      },
    });
    res.cookies.set(SESSION_COOKIE_NAME, token, {
      httpOnly: true,
      secure: isSecureRequest(request),
      sameSite: "lax",
      path: "/",
      expires: new Date(expiresAt),
    });
    return res;
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Login failed") },
      { status: 400 }
    );
  }
}
