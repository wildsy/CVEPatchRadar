import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { getDb, updateAppSetting } from "@/db";
import { settings, users } from "@/db/schema";
import { requireAuthenticated } from "@/lib/auth";
import {
  EMAIL_OTP_MAX_ATTEMPTS,
  maskEmail,
  verifyEmailOtpHash,
} from "@/lib/email";
import { checkRateLimit, getClientIpHash, safeErrorMessage } from "@/lib/security";

const VerifySetupSchema = z.object({
  emailOtpCode: z.string().min(6).max(12),
});

interface PendingRecord {
  email: string;
  hash: string;
  expiresAt: string;
  attempts: number;
}

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;
  if (!auth.user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ipHash = getClientIpHash(request);
  const rl = await checkRateLimit({
    key: `emailotp:verify-setup:${auth.user.id}:${ipHash}`,
    maxRequests: 8,
    windowMs: 15 * 60 * 1000,
    lockoutMs: 15 * 60 * 1000,
  });
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many verification attempts. Try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  try {
    const body = await request.json();
    const { emailOtpCode } = VerifySetupSchema.parse(body);

    const db = await getDb();
    const settingKey = `email_otp_pending:${auth.user.id}`;
    const rows = await db
      .select()
      .from(settings)
      .where(eq(settings.key, settingKey))
      .limit(1);

    if (!rows[0]) {
      return NextResponse.json(
        { error: "No pending recovery email verification found. Request a new code." },
        { status: 400 }
      );
    }

    const pending = JSON.parse(rows[0].value) as PendingRecord;
    if (pending.attempts >= EMAIL_OTP_MAX_ATTEMPTS) {
      await db.delete(settings).where(eq(settings.key, settingKey));
      return NextResponse.json(
        { error: "Too many wrong attempts. Request a new verification code." },
        { status: 401 }
      );
    }

    const valid = verifyEmailOtpHash(
      `setup:${auth.user.id}`,
      emailOtpCode,
      pending.hash,
      pending.expiresAt
    );
    if (!valid) {
      await updateAppSetting(
        settingKey,
        JSON.stringify({ ...pending, attempts: pending.attempts + 1 })
      );
      return NextResponse.json(
        { error: "Invalid or expired 6-digit email code." },
        { status: 401 }
      );
    }

    await db
      .update(users)
      .set({ adminEmail: pending.email })
      .where(eq(users.id, auth.user.id));
    await db.delete(settings).where(eq(settings.key, settingKey));

    return NextResponse.json({
      ok: true,
      hasRecoveryEmail: true,
      recoveryEmailMasked: maskEmail(pending.email),
    });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Unable to verify recovery email") },
      { status: 400 }
    );
  }
}
