import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { getDb, updateAppSetting } from "@/db";
import { users } from "@/db/schema";
import { requireAuthenticated, verifyPassword } from "@/lib/auth";
import {
  generateEmailOtp,
  hashEmailOtp,
  isEmailConfigured,
  maskEmail,
  sendEmailOtp,
} from "@/lib/email";
import { checkRateLimit, getClientIpHash, safeErrorMessage } from "@/lib/security";

const SetupEmailSchema = z.object({
  email: z.string().trim().email("Enter a valid email address.").max(180),
  currentPassword: z.string().min(1).max(128),
});

const FIFTEEN_MIN_MS = 15 * 60 * 1000;

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;
  if (!auth.user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  if (!isEmailConfigured()) {
    return NextResponse.json(
      { error: "Email delivery is not configured (set RESEND_API_KEY or BREVO_API_KEY, plus EMAIL_FROM in environment variables)." },
      { status: 400 }
    );
  }

  const ipHash = getClientIpHash(request);
  const rl = await checkRateLimit({
    key: `emailotp:setup:${auth.user.id}:${ipHash}`,
    maxRequests: 3,
    windowMs: FIFTEEN_MIN_MS,
    lockoutMs: FIFTEEN_MIN_MS,
  });
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many verification emails requested. Try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  try {
    const body = await request.json();
    const { email, currentPassword } = SetupEmailSchema.parse(body);
    const normalizedEmail = email.toLowerCase();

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

    const { code, expiresAt } = generateEmailOtp();
    const hash = hashEmailOtp(`setup:${user.id}`, code);
    const sent = await sendEmailOtp({
      to: normalizedEmail,
      code,
      purpose: "recovery email verification",
    });
    if (!sent.sent) {
      return NextResponse.json({ error: sent.reason }, { status: 502 });
    }

    await updateAppSetting(
      `email_otp_pending:${user.id}`,
      JSON.stringify({ email: normalizedEmail, hash, expiresAt, attempts: 0 })
    );

    return NextResponse.json({
      ok: true,
      maskedEmail: maskEmail(normalizedEmail),
    });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Unable to send verification email") },
      { status: 400 }
    );
  }
}
